import json
import os

import pytest

from garak.alerts import AlertManager
from garak.audit import AuditWriter
from garak.clock import FakeClock
from garak.config import GarakConfig
from garak.keystore import KeyStore
from garak.service import GarakService


class Vault:
    def __init__(self):
        self.items = {}

    def create_item(self, item, *, timeout_seconds, deadline=None, cancel_event=None):
        if item['name'] in self.items:
            raise FileExistsError()
        self.items[item['name']] = item


def test_create_authorization_validation_audit_alerts(short_home):
    clock = FakeClock()
    cfg = GarakConfig(home_dir=short_home, allowed_peers=frozenset({'127.0.0.1'}))
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    audit = AuditWriter(cfg.audit_dir, cfg.state_dir, root=cfg.home_dir, max_bytes=cfg.audit_max_bytes, clock=clock)
    events = []
    alerts = AlertManager(cfg.alerts_dir, root=cfg.home_dir, clock=clock, notifier=events.append)
    vault = Vault()
    service = GarakService(cfg, vault=vault, keystore=store, audit=audit, alerts=alerts, clock=clock)
    def key(agent, **kw):
        return service.admin_create_key(agent_id=agent, agent_name=agent, scopes=[], peer_uid=os.geteuid(), **kw)
    writer = key('writer')
    service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
    reader = key('reader')
    assert reader['key']['role'] == 'read-only'
    with pytest.raises(ValueError):
        service.admin_set_role(agent_id='other', role='invalid', peer_uid=os.geteuid())
    def send(token, body, peer='127.0.0.1'):
        return service.handle_create(peer_ip=peer, auth_header='Bearer ' + token, content_type='application/json', raw_body=body)
    secret = 'test-secret-never-log-971'
    body = json.dumps({'name': 'example', 'type': 'login', 'password': secret}).encode()
    assert send(reader['token'], body).status == 403
    assert send(writer['token'], body, '192.0.2.1').status == 403
    assert send('bad', body).status == 401
    assert send(writer['token'], b'{').status == 400
    assert send(writer['token'], json.dumps({'name': 'x', 'type': 'card'}).encode()).status == 400
    assert send(writer['token'], body).status == 201
    assert send(writer['token'], body).status == 409
    note = json.dumps({'name': 'note', 'type': 'secure_note', 'notes': secret}).encode()
    assert send(writer['token'], note).status == 201
    assert len(events) == 8
    assert secret not in json.dumps(events)
    records = [json.loads(line) for file in cfg.audit_dir.glob('audit-*.jsonl') for line in file.read_text().splitlines()]
    assert len([r for r in records if r['operation'] == 'secret_create' and r['outcome'] != 'pending']) == 8
    assert secret not in json.dumps(records)
    audit.close()
    store.close()


def test_bitwarden_create_uses_folder_and_stdin(short_home):
    import base64
    import threading
    from garak.vault import BitwardenCLIAdapter

    adapter = object.__new__(BitwardenCLIAdapter)
    adapter._config = GarakConfig(home_dir=short_home, fetch_sync_max_age_seconds=60.0)
    adapter._clock = FakeClock()
    adapter._op_lock = threading.Lock()
    adapter._session = 'session'
    adapter._index = None
    adapter._index_built_at = None
    adapter._sync_in_progress = False
    adapter._sync_ok = False
    adapter._sync_timed_out = False
    adapter._last_sync_started_at = None
    adapter._last_sync_completed_at = None
    adapter._acquire_profile_flock = lambda **kw: 1
    adapter._release_profile_flock = lambda fd: None
    adapter._ensure_session_locked = lambda deadline: None
    adapter._invalidate_health_cache = lambda: None
    assert not hasattr(adapter, '_agent_folder_id')
    calls = []
    folders = []
    def fake_sync(deadline):
        calls.append((('sync', '--nointeraction'), None))
        adapter._index = None
        adapter._index_built_at = None
        adapter._sync_ok = True
        adapter._last_sync_started_at = adapter._clock.monotonic()
        adapter._last_sync_completed_at = adapter._clock.monotonic()
    adapter._sync_locked = fake_sync
    folder_uuid = '11111111-1111-4111-8111-0000000000f1'
    item_seq = {'n': 0}
    def run(args, *, timeout, session, input_bytes=None):
        calls.append((tuple(args), input_bytes))
        if args[:2] == ['list', 'items']:
            return 0, b'[]', b''
        if args[:2] == ['list', 'folders']:
            return 0, json.dumps(folders).encode('utf-8'), b''
        if args[:2] == ['create', 'folder']:
            assert json.loads(base64.b64decode(input_bytes)) == {'name': 'agent-created'}
            folders.append({'id': folder_uuid, 'name': 'agent-created'})
            return 0, json.dumps({'object': 'folder', 'id': folder_uuid, 'name': 'agent-created'}).encode('utf-8'), b''
        if args[:2] == ['create', 'item']:
            payload = json.loads(base64.b64decode(input_bytes))
            assert payload['folderId'] == folder_uuid
            item_seq['n'] += 1
            created_uuid = f"11111111-1111-4111-8111-{item_seq['n']:012x}"
            return (
                0,
                json.dumps(
                    {
                        'object': 'item',
                        'id': created_uuid,
                        'name': payload['name'],
                        'type': payload['type'],
                    }
                ).encode('utf-8'),
                b'',
            )
        raise AssertionError(args)
    adapter._run_bw = run
    created_id = adapter.create_item({'name': 'x', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert created_id == '11111111-1111-4111-8111-000000000001'
    assert [c[0][:2] for c in calls] == [
        ('sync', '--nointeraction'),
        ('list', 'items'),
        ('list', 'folders'),
        ('create', 'folder'),
        ('create', 'item'),
    ]
    assert sum(c[0] == ('encode',) for c in calls) == 0
    assert adapter._index is None
    assert not hasattr(adapter, '_agent_folder_id')
    # Every write runs a fresh sync, live item list, and live folder list (no stale write caches),
    # while still avoiding bw encode and redundant post-create bw sync (4 calls total).
    calls.clear()
    adapter.create_item({'name': 'y', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert [c[0][:2] for c in calls] == [
        ('sync', '--nointeraction'),
        ('list', 'items'),
        ('list', 'folders'),
        ('create', 'item'),
    ]


def test_http_admin_and_real_bw_cli(harness):
    import importlib.util
    from garak.admin_client import AdminClient, AdminClientError
    from garak.admin_socket import AdminSocketServer
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-create'
    state = root / 'vault.json'
    calls = root / 'calls.jsonl'
    state.write_text(json.dumps({'items': [], 'folders': []}))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
state = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f: f.write(json.dumps(a) + "\\n")
if a[0] == 'status': print(json.dumps({{'serverUrl':{harness.config.vault_url!r},'userEmail':{harness.config.vault_account!r},'status':'locked'}}))
elif a[0] == 'unlock': print('session')
elif a[0] == 'sync': print('Synced')
elif a[0] == 'lock': print('Locked')
elif a[0] == 'list': print(json.dumps(state[a[1]]))
elif a[0] == 'encode': print(base64.b64encode(sys.stdin.buffer.read()).decode())
elif a[0] == 'create':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "11111111-1111-4111-8111-%012x" % (len(state[a[1] + 's']) + 1)
    state[a[1] + 's'].append(obj)
    with open(state_path, 'w') as f: json.dump(state, f)
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    from dataclasses import replace
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None)
    cfg.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider)
    harness.service.vault = adapter
    events = []
    harness.alerts.notifier = events.append
    harness.alerts._start_delivery_worker()
    server = AdminSocketServer(cfg.admin_socket_path, harness.service, root=cfg.home_dir)
    server.start()
    client = AdminClient(cfg.admin_socket_path)
    secret = 'never-expose-password-3819'
    try:
        writers = [client.key_create(agent_id=a, agent_name=a, scopes=[]) for a in ('WriterA', 'WriterB')]
        for agent in ('WriterA', 'WriterB'):
            client.role_set(agent_id=agent, role='read-write')
        reader = client.key_create(agent_id='Auditor', agent_name='Auditor', scopes=[])
        with pytest.raises(AdminClientError):
            client.role_set(agent_id='Auditor', role='invalid')
        assert any(r['agent_id'] == 'auditor' and r['role'] == 'read-only' for r in client.role_list()['roles'])
        def post(token, value):
            raw = value if isinstance(value, bytes) else json.dumps(value).encode()
            status, _, body = harness.http_request('POST', '/v1/secrets/create', body=raw, headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
            assert secret not in json.dumps(body)
            return status
        for i, writer in enumerate(writers):
            assert post(writer['token'], {'name': f'login-{i}', 'type': 'login', 'username': secret, 'password': secret}) == 201
            assert post(writer['token'], {'name': f'note-{i}', 'type': 'secure_note', 'notes': secret}) == 201
        assert post(writers[0]['token'], {'name': ' LOGIN-0 ', 'type': 'login', 'password': secret}) == 409
        assert post(reader['token'], {'name': 'x', 'type': 'login', 'password': secret}) == 403
        assert post('invalid', b'{}') == 401
        for value in (b'{', b'{}', b'x' * (cfg.max_body_bytes + 1), {'name': ' ', 'type': 'login', 'password': secret}, {'name': 'x', 'type': 'card'}, {'name': 'x', 'type': 'login'}):
            assert post(writers[0]['token'], value) in (400, 413)
        client.key_revoke(key_id=writers[0]['key']['key_id'])
        assert post(writers[0]['token'], b'{}') == 401
        db = json.loads(state.read_text())
        assert len(db['items']) == 4
        assert len(db['folders']) == 1 and db['folders'][0]['name'] == 'agent-created'
        assert all(x['folderId'] == db['folders'][0]['id'] for x in db['items'])
        commands = [json.loads(x) for x in calls.read_text().splitlines()]
        assert sum(c[0] == 'encode' for c in commands) == 0
        assert sum(c[:2] == ['list', 'folders'] for c in commands) == 4
        assert sum(c[:2] == ['create', 'folder'] for c in commands) == 1
        assert sum(c[:2] == ['create', 'item'] for c in commands) == 4
        assert sum(c[0] == 'sync' for c in commands) == 5
        records = [r for r in harness.read_all_audit_records() if r['operation'] == 'secret_create' and r['outcome'] != 'pending']
        assert len(records) == len(events) == 14
        assert all({'operation', 'agent_id', 'key_id', 'peer_ip', 'item_name', 'item_type', 'outcome', 'request_id'} <= r.keys() for r in records)
        assert secret not in json.dumps(records) and secret not in json.dumps(events)
        spec = importlib.util.spec_from_file_location('discord_adapter', 'deploy/discord-alert-adapter.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rendered = [module.format_message(event) for event in events]
        assert 'secret was created' in str(rendered[0])
        assert any('denied or failed' in str(x) for x in rendered)
        assert secret not in str(rendered)
    finally:
        server.stop()


def test_existing_keystore_migrates_with_write_disabled(short_home):
    import sqlite3
    cfg = GarakConfig(home_dir=short_home)
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    record, token = store.create_key(agent_id='Writer', agent_name='Writer', scopes=[], created_at_iso='2026-01-01')
    store.close()
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute('DROP TABLE agent_roles')
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    try:
        assert store.authenticate_token(token).record is not None
        assert store.get_agent_role(record.agent_id) == 'read-only'
    finally:
        store.close()


def test_tampered_capability_and_audit_failure_fail_closed(harness, monkeypatch):
    from garak.errors import AuditUnavailableError
    service = harness.service
    vault = Vault()
    service.vault = vault
    auditor = service.admin_create_key(agent_id='Auditor', agent_name='Auditor', scopes=[], peer_uid=os.geteuid())
    writer = service.admin_create_key(agent_id='Writer', agent_name='Writer', scopes=[], peer_uid=os.geteuid())
    service.admin_set_role(agent_id='Writer', role='read-write', peer_uid=os.geteuid())
    body = json.dumps({'name': 'test', 'type': 'login', 'password': 'hidden'}).encode()
    def send(token):
        return service.handle_create(peer_ip='127.0.0.1', auth_header='Bearer ' + token, content_type='application/json', raw_body=body)
    assert send(auditor['token']).status == 403
    def fail(record):
        raise AuditUnavailableError('unavailable')
    monkeypatch.setattr(service.audit, 'write', fail)
    assert send(writer['token']).status == 503
    assert not vault.items
    service.vault = harness.vault

@pytest.mark.parametrize('agent', ['reader', 'writer', 'owner', 'auditor'])
def test_role_change_applies_to_existing_keys_and_is_audited(harness, agent):
    from garak.admin_client import AdminClient
    from garak.admin_socket import AdminSocketServer
    service = harness.service
    vault = Vault()
    service.vault = vault
    harness.home_dir.chmod(0o700)
    server = AdminSocketServer(harness.config.admin_socket_path, service, root=harness.home_dir)
    server.start()
    try:
        client = AdminClient(harness.config.admin_socket_path)
        key = client.key_create(agent_id=agent.upper(), agent_name=agent, scopes=['*'])
        body = json.dumps({'name': agent, 'type': 'login', 'password': 'hidden-value'}).encode()
        def send():
            return service.handle_create(peer_ip='127.0.0.1', auth_header='Bearer ' + key['token'], content_type='application/json', raw_body=body)
        assert key['key']['role'] == 'read-only'
        assert send().status == 403
        change = client.role_set(agent_id=agent, role='read-write')
        assert send().status == 201
        assert client.key_list()['keys'][-1]['role'] == 'read-write'
        client.role_set(agent_id=agent, role='read-only')
        assert send().status == 403
        records = [r for r in harness.read_all_audit_records() if r['operation'] == 'admin_role_set' and r['agent_id'] == agent]
        assert [(r['old_role'], r['new_role']) for r in records] == [('read-only', 'read-write'), ('read-write', 'read-only')]
        assert records[0]['request_id'] == change['request_id']
        assert records[0]['peer_uid'] == os.geteuid()
    finally:
        server.stop()
        service.vault = harness.vault


def test_legacy_write_flag_migrates(short_home):
    import sqlite3
    cfg = GarakConfig(home_dir=short_home)
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    store.create_key(agent_id='Auditor', agent_name='Auditor', scopes=[], created_at_iso='2026-01-01')
    store.close()
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute('DROP TABLE agent_roles')
        conn.execute('ALTER TABLE keys ADD COLUMN can_write INTEGER NOT NULL DEFAULT 0')
        conn.execute('UPDATE keys SET can_write = 1')
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    try:
        assert store.get_agent_role(' AUDITOR ') == 'read-write'
        assert 'can_write' not in {r[1] for r in store._conn.execute('PRAGMA table_info(keys)')}
    finally:
        store.close()


def test_encode_bw_payload_matches_bw_encode_utf8_json():
    import base64
    from garak.vault import _encode_bw_payload

    sample = {
        'name': 'writer machine credential — Auditor',
        'type': 2,
        'secureNote': {'type': 0},
        'notes': 'TOKEN="alpha=1"\nUNICODE=🔐café\n',
        'folderId': 'folder-123',
    }
    encoded = _encode_bw_payload(sample)
    assert isinstance(encoded, bytes)
    assert b'\n' not in encoded
    decoded_utf8 = base64.b64decode(encoded, validate=True).decode('utf-8')
    assert json.loads(decoded_utf8) == sample
    assert decoded_utf8 == json.dumps(sample, separators=(',', ':'), ensure_ascii=False)


def test_warm_create_uses_fresh_sync_and_live_checks_without_encode(harness):
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-create'
    state = root / 'vault-state.json'
    calls = root / 'calls.jsonl'
    seed_items = [{'id': '11111111-1111-4111-8111-000000000001', 'type': 1, 'name': 'seed/login', 'login': {'password': 'seed-pw'}}]
    seed_folders = [{'id': 'folder-orig', 'name': 'agent-created'}]
    state.write_text(json.dumps({
        'remote_items': list(seed_items),
        'remote_folders': list(seed_folders),
        'local_items': [],
        'local_folders': [],
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
state = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('unlocked-session')
elif a[0] == 'sync':
    state['local_items'] = copy.deepcopy(state['remote_items'])
    state['local_folders'] = copy.deepcopy(state['remote_folders'])
    with open(state_path, 'w') as f:
        json.dump(state, f)
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(state['local_' + a[1]]))
elif a[0] == 'get':
    matches = [it for it in state['local_items'] if it['id'] == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    if a[1] == 'folder':
        obj['id'] = "22222222-2222-4222-8222-%012x" % (len(state['remote_folders']) + 0xf01)
        state['remote_folders'].append(copy.deepcopy(obj))
        state['local_folders'].append(copy.deepcopy(obj))
    else:
        valid_folders = {{f['id'] for f in state['remote_folders']}}
        if obj.get('folderId') not in valid_folders:
            sys.stderr.write('Folder does not exist.\\n')
            sys.exit(1)
        obj['id'] = "22222222-2222-4222-8222-%012x" % (len(state['remote_items']) + 1)
        state['remote_items'].append(copy.deepcopy(obj))
        state['local_items'].append(copy.deepcopy(obj))
    with open(state_path, 'w') as f:
        json.dump(state, f)
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        background_sync_interval_seconds=120.0,
        health_slow_sync_grace_seconds=300.0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        key = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}

        st, _, fetched = harness.http_request(
            'POST', '/v1/secrets/fetch', body=json.dumps({'name': 'seed/login'}).encode(), headers=headers
        )
        assert st == 200 and fetched['value'] == 'seed-pw'
        assert adapter._index is not None
        calls.write_text('')

        # Warm create: runs 4 clean subprocesses (sync, list items, list folders, create item),
        # with 0 bw encode subprocesses and 0 redundant post-create bw sync subprocesses.
        harness.clock.advance(45.0)
        auditor_secret = 'fixture-auditor-token-9928'
        st, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': 'writer machine credential - Auditor',
                'type': 'secure_note',
                'notes': f'MACHINE_TOKEN={auditor_secret}',
            }).encode(),
            headers=headers,
        )
        assert st == 201
        assert adapter._index is None
        recorded = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in recorded] == [
            ['sync', '--nointeraction'],
            ['list', 'items'],
            ['list', 'folders'],
            ['create', 'item'],
        ]
        create_records = [
            r for r in harness.read_all_audit_records()
            if r['operation'] == 'secret_create' and r.get('outcome') == 'created'
        ]
        assert 'item_id' not in create_records[-1]

        # Immediate fetch after create runs a fresh post-create sync (never reusing
        # pre-mutation sync even with fetch_sync_max_age_seconds > 0).
        calls.write_text('')
        st, _, got = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({
                'name': 'writer machine credential - Auditor',
                'selector': {'kind': 'custom', 'name': 'MACHINE_TOKEN'},
            }).encode(),
            headers=headers,
        )
        assert st == 200 and got['value'] == auditor_secret
        recorded_fetch = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in recorded_fetch] == [
            ['sync', '--nointeraction'],
            ['list', 'items'],
            ['get', 'item'],
        ]

        # Subsequent fetch within fetch_sync_max_age_seconds reuses the post-create sync (0 syncs).
        calls.write_text('')
        st2, _, got2 = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({
                'name': 'writer machine credential - Auditor',
                'selector': {'kind': 'custom', 'name': 'MACHINE_TOKEN'},
            }).encode(),
            headers=headers,
        )
        assert st2 == 200 and got2['value'] == auditor_secret
        recorded_fetch_2 = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in recorded_fetch_2] == [['get', 'item']]

        # Duplicate detection syncs and checks live items cleanly without spawning create item.
        calls.write_text('')
        st, _, dup_body = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': '  writer machine credential - auditor  ',
                'type': 'secure_note',
                'notes': 'MACHINE_TOKEN=other',
            }).encode(),
            headers=headers,
        )
        assert st == 409 and dup_body['error']['code'] == 'conflict'
        recorded_dup = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in recorded_dup] == [
            ['sync', '--nointeraction'],
            ['list', 'items'],
        ]

        # If agent-created folder is deleted upstream before TTL expiry, fresh sync + list folders
        # sees the deletion pre-write, creates the folder once, and creates the item once (no failed submission or replay).
        db = json.loads(state.read_text())
        db['remote_folders'] = []
        state.write_text(json.dumps(db))
        calls.write_text('')
        st, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'after-folder-delete', 'type': 'secure_note', 'notes': 'K=V'}).encode(),
            headers=headers,
        )
        assert st == 201
        healed = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in healed] == [
            ['sync', '--nointeraction'],
            ['list', 'items'],
            ['list', 'folders'],
            ['create', 'folder'],
            ['create', 'item'],
        ]
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_create_recovers_from_session_invalidation_and_detects_upstream_duplicate(harness):
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-recover-create'
    state = root / 'recover-vault.json'
    state.write_text(json.dumps({
        'items': [{'id': '11111111-1111-4111-8111-000000000001', 'type': 1, 'name': 'seed/login', 'login': {'password': 'pw'}}],
        'folders': [{'id': 'folder-1', 'name': 'agent-created'}],
        'active_session': 'sess-0',
        'unlocks': 0,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, os, sys
state_path = {str(state)!r}
state = json.load(open(state_path))
a = sys.argv[1:]
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
    sys.exit(0)
if a[0] == 'unlock':
    state['unlocks'] += 1
    state['active_session'] = f"sess-{{state['unlocks']}}"
    json.dump(state, open(state_path, 'w'))
    print(state['active_session'])
    sys.exit(0)
if os.environ.get('BW_SESSION') != state.get('active_session'):
    sys.stderr.write('Vault is locked.\\n')
    sys.exit(1)
if a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(state[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in state['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "33333333-3333-4333-8333-%012x" % (len(state['items']) + 1)
    state['items'].append(obj)
    json.dump(state, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        key = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}

        # Warm session, index, and folder cache.
        assert harness.http_request(
            'POST', '/v1/secrets/fetch', body=json.dumps({'name': 'seed/login'}).encode(), headers=headers
        )[0] == 200
        assert harness.http_request(
            'POST', '/v1/secrets/create',
            body=json.dumps({'name': 'first-item', 'type': 'login', 'password': 'p1'}).encode(),
            headers=headers,
        )[0] == 201

        # Invalidate BW_SESSION externally: warm create hits `Vault is locked.` on `bw create item`,
        # recovers once (`status` + `unlock` + `sync`), and succeeds with 201.
        db = json.loads(state.read_text())
        db['active_session'] = 'invalidated'
        state.write_text(json.dumps(db))
        st, _, _ = harness.http_request(
            'POST', '/v1/secrets/create',
            body=json.dumps({'name': 'recovered-item', 'type': 'login', 'password': 'p2'}).encode(),
            headers=headers,
        )
        assert st == 201
        assert adapter.metrics()['unlock_recovery_count'] == 1

        # Invalidate BW_SESSION AND add an external item with the same name upstream:
        # recovery sync discovers the upstream item and returns 409 conflict instead of duplicating.
        db = json.loads(state.read_text())
        db['active_session'] = 'invalidated-again'
        db['items'].append({'id': 'ext-1', 'type': 1, 'name': 'upstream-dup', 'login': {'password': 'ext'}})
        state.write_text(json.dumps(db))
        st, _, body = harness.http_request(
            'POST', '/v1/secrets/create',
            body=json.dumps({'name': 'UPSTREAM-DUP', 'type': 'login', 'password': 'ours'}).encode(),
            headers=headers,
        )
        assert st == 409 and body['error']['code'] == 'conflict'
        assert sum(it['name'].casefold() == 'upstream-dup' for it in json.loads(state.read_text())['items']) == 1
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_create_deadlines_bound_all_locks_and_respect_cancellation(harness):
    import fcntl
    import threading
    import time
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter

    service = harness.service
    key = service.admin_create_key(
        agent_id='writer', agent_name='Writer', scopes=[], peer_uid=os.geteuid()
    )['token']
    service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
    raw = json.dumps({'name': 'bounded-item', 'type': 'login', 'password': 'secret'}).encode()

    orig_cfg = service.config
    try:
        # 1. Pre-write cancellation aborts without mutating the vault and records 499 in audit.
        vault = Vault()
        service.vault = vault
        cancel = threading.Event()
        cancel.set()
        resp = service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + key,
            content_type='application/json',
            raw_body=raw,
            cancel_event=cancel,
        )
        assert resp.status == 503 and resp.body['error']['code'] == 'unavailable'
        assert not vault.items
        last_audit = [r for r in harness.read_all_audit_records() if r['operation'] == 'secret_create'][-1]
        assert last_audit['http_status'] == 499
        assert last_audit['reason'] == 'cancelled_before_write'
        assert last_audit['outcome'] == 'error'

        # 2. Contended _release_lock and _worker_lock return 503 within read_timeout_seconds.
        service.config = replace(service.config, read_timeout_seconds=0.06)
        for lock in (service._release_lock, service._worker_lock):
            assert lock.acquire(blocking=False)
            try:
                t0 = time.monotonic()
                r = service.handle_create(
                    peer_ip='127.0.0.1',
                    auth_header='Bearer ' + key,
                    content_type='application/json',
                    raw_body=raw,
                )
                elapsed = time.monotonic() - t0
            finally:
                lock.release()
            assert r.status == 503 and r.body['error']['code'] == 'unavailable'
            assert elapsed < 0.3
            assert not vault.items

        # 3. Arrival-based remaining budget is passed to vault.create_item (never restarted).
        seen_timeouts = []
        seen_deadlines = []
        class RecordingVault:
            def create_item(self, item, *, timeout_seconds, deadline=None, cancel_event=None):
                seen_timeouts.append(timeout_seconds)
                seen_deadlines.append((deadline, cancel_event))

            def lock_on_shutdown(self):
                return None

        service.vault = RecordingVault()
        service.config = replace(service.config, read_timeout_seconds=10.0)
        orig_acquire = service._acquire_lock_until
        def delayed_acquire(lock, deadline, **kw):
            if lock is service._release_lock:
                harness.clock.advance(3.5)
            return orig_acquire(lock, deadline, **kw)
        service._acquire_lock_until = delayed_acquire
        try:
            ev = threading.Event()
            r = service.handle_create(
                peer_ip='127.0.0.1',
                auth_header='Bearer ' + key,
                content_type='application/json',
                raw_body=raw,
                cancel_event=ev,
            )
            assert r.status == 201
            assert len(seen_timeouts) == 1 and 6.0 <= seen_timeouts[0] <= 6.6
            assert seen_deadlines[0][0] is not None and seen_deadlines[0][1] is ev
        finally:
            service._acquire_lock_until = orig_acquire

        # 4. Contended adapter._op_lock and profile flock in BitwardenCLIAdapter.create_item are deadline-bounded.
        harness.config.home_dir.chmod(0o700)
        adapter = BitwardenCLIAdapter(harness.config, harness.master_provider)
        assert adapter._op_lock.acquire(blocking=False)
        try:
            t0 = time.monotonic()
            with pytest.raises(VaultUnavailableError, match='read_timeout'):
                adapter.create_item({'name': 'x', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=0.06)
            assert time.monotonic() - t0 < 0.3
        finally:
            adapter._op_lock.release()

        lock_fd = os.open(str(adapter._config.bw_lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            t0 = time.monotonic()
            with pytest.raises(VaultUnavailableError, match='read_timeout'):
                adapter.create_item({'name': 'x', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=0.06)
            assert time.monotonic() - t0 < 0.3
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
    finally:
        service.vault = harness.vault
        service.config = orig_cfg


def test_blocker1_b2_i1_never_replays_spawned_create_and_validates_returned_id(
    harness, monkeypatch
):
    """Review pass 2 B2 + I1 + I2:
    - Separate remote vs local vault state (bw list reads local; only bw sync copies remote -> local).
    - Once `bw create item` or `bw create folder` spawns, NEVER auto-replay it on ANY error:
      HTTP 502, mixed session-key diagnostic, Vault is locked, missing-folder text, bw_timeout
      (including delayed visibility across caller retry and fresh adapter restart), or profile repair.
    - Exit 0 from `bw create item` or `bw create folder` parses stdout JSON and requires a non-empty
      string `id`; empty/malformed output invalidates `_sync_ok = False` + `_index = None` and raises
      `VaultUnavailableError("create_malformed_response")` (never HTTP 201).
    - Final audit failure in `GarakService.handle_create` after a committed write returns HTTP 503
      `unavailable` while recording `audit_unavailable_after_commit` metric and write alert.
    """
    from dataclasses import replace
    from garak.errors import AuditUnavailableError, VaultLockedError, VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter, FieldSelector

    root = harness.home_dir.parent
    script = root / 'bw-b2'
    state = root / 'b2-r2-state.json'
    calls = root / 'b2-r2-calls.jsonl'
    state.write_text(json.dumps({
        'remote_items': [{'id': '11111111-1111-4111-8111-000000000001', 'type': 1, 'name': 'seed', 'login': {'password': 'pw'}}],
        'remote_folders': [{'id': 'folder-1', 'name': 'agent-created'}],
        'pending_remote_items': [],
        'reveal_pending_on_sync': False,
        'local_items': [],
        'local_folders': [],
        'item_mode': 'ok',
        'folder_mode': 'ok',
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys, time
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-b2')
elif a[0] == 'sync':
    if st.get('reveal_pending_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    st['local_items'] = copy.deepcopy(st['remote_items'])
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['local_items'] if x.get('id') == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    fmode = st.get('folder_mode', 'ok')
    st['folder_mode'] = 'ok'
    if fmode == 'persist_then_session_err':
        obj['id'] = "44444444-4444-4444-8444-%012x" % (len(st['remote_folders']) + 1)
        st['remote_folders'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502; failed to unwrap session key\\n')
        sys.exit(1)
    if fmode == 'persist_then_timeout':
        obj['id'] = "44444444-4444-4444-8444-%012x" % (len(st['remote_folders']) + 1)
        st['remote_folders'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        time.sleep(3.0)
        sys.exit(0)
    if fmode == 'malformed_empty':
        json.dump(st, open(state_path, 'w'))
        sys.exit(0)
    if fmode == 'malformed_no_id':
        json.dump(st, open(state_path, 'w'))
        print(json.dumps({{'name': 'agent-created', 'id': '   '}}))
        sys.exit(0)
    obj['id'] = "44444444-4444-4444-8444-%012x" % (len(st['remote_folders']) + 1)
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    mode = st.get('item_mode', 'ok')
    st['item_mode'] = 'ok'
    if mode == 'ambiguous_502':
        obj['id'] = "55555555-5555-4555-8555-%012x" % (len(st['remote_items']) + 0x100)
        st['remote_items'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway\\n')
        sys.exit(1)
    if mode == 'mixed_session_key_delayed':
        # Upstream accepted commit with delayed visibility, CLI emits mixed session-key diagnostic.
        obj['id'] = "55555555-5555-4555-8555-%012x" % (len(st['remote_items']) + 0x200)
        st['pending_remote_items'].append(copy.deepcopy(obj))
        st['reveal_pending_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway; invalid session key state\\n')
        sys.exit(1)
    if mode == 'missing_folder_err':
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('Folder does not exist.\\n')
        sys.exit(1)
    if mode == 'timeout_delayed':
        obj['id'] = "55555555-5555-4555-8555-%012x" % (len(st['remote_items']) + 0x300)
        st['pending_remote_items'].append(copy.deepcopy(obj))
        st['reveal_pending_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        time.sleep(3.0)
        sys.exit(0)
    if mode == 'malformed_empty':
        json.dump(st, open(state_path, 'w'))
        sys.exit(0)
    if mode == 'malformed_missing_id':
        json.dump(st, open(state_path, 'w'))
        print(json.dumps({{'object': 'item', 'name': obj['name'], 'id': ''}}))
        sys.exit(0)
    obj['id'] = "55555555-5555-4555-8555-%012x" % (len(st['remote_items']) + 1)
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        assert not hasattr(adapter, '_agent_folder_id')
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
        assert adapter._index is not None and adapter._sync_ok is True

        # 1. Mixed session-key error text on `bw create item` NEVER enters recovery/replay (1 create submission!).
        st = json.loads(state.read_text())
        st['item_mode'] = 'mixed_session_key_delayed'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultLockedError, match='session_invalidated'):
            adapter.create_item({'name': 'mixed-err-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'item'] for c in logged) == 1
        assert adapter._session is None and adapter._sync_ok is False and adapter._index is None

        # Delayed upstream commit becomes visible on sync: caller retry and restarted adapter both reject with 409!
        st = json.loads(state.read_text())
        st['reveal_pending_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(FileExistsError):
            adapter.create_item({'name': 'MIXED-ERR-ITEM', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 0

        # 2. Missing-folder text on `bw create item` NEVER replays `bw create item`.
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
        st = json.loads(state.read_text())
        st['item_mode'] = 'missing_folder_err'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='create_operation_failed'):
            adapter.create_item({'name': 'no-folder-replay', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1
        assert adapter._sync_ok is False and adapter._index is None

        # 3. `bw_timeout` on `bw create item` clears `_sync_ok` + `_index`; restarted adapter reconciles via sync (0 new submissions).
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
        st = json.loads(state.read_text())
        st['item_mode'] = 'timeout_delayed'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='bw_timeout'):
            adapter.create_item({'name': 'timed-out-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=5.0, deadline=harness.clock.monotonic() + 1.2)
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1
        assert adapter._sync_ok is False and adapter._index is None

        st = json.loads(state.read_text())
        st['reveal_pending_on_sync'] = True
        state.write_text(json.dumps(st))
        restarted_adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        calls.write_text('')
        with pytest.raises(FileExistsError):
            restarted_adapter.create_item({'name': 'timed-out-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 0
        assert sum(it['name'] == 'timed-out-item' for it in json.loads(state.read_text())['remote_items']) == 1

        # 4. Folder creation persistence followed by lost response (session-key error / timeout / malformed output):
        #    NEVER replays `bw create folder`, NEVER spawns `bw create item`, clears `_sync_ok` + `_index`,
        #    blocks subsequent folder creations while unreconciled, and reuses the single persisted folder once synced!
        st = json.loads(state.read_text())
        st['remote_folders'] = []
        st['folder_mode'] = 'malformed_empty'
        state.write_text(json.dumps(st))
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
        assert adapter._sync_ok is True and adapter._index is not None
        with pytest.raises(VaultUnavailableError, match='create_malformed_response'):
            adapter.create_item({'name': 'bad-folder-json', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert adapter._sync_ok is False and adapter._index is None

        # While the spawned folder remains absent on sync, subsequent creates fail closed with 0 create submissions!
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='pending_mutation_unreconciled'):
            adapter.create_item({'name': 'blocked-until-folder-reconciles', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0

        # Once the folder becomes visible on sync (and is later deleted upstream cleanly), malformed_no_id is also rejected.
        st = json.loads(state.read_text())
        st['remote_folders'] = [{'id': '44444444-4444-4444-8444-0000000000a1', 'name': 'agent-created'}]
        state.write_text(json.dumps(st))
        harness.clock.advance(301.0)
        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        st = json.loads(state.read_text())
        st['remote_folders'] = []
        st['folder_mode'] = 'malformed_no_id'
        state.write_text(json.dumps(st))
        with pytest.raises(VaultUnavailableError, match='create_malformed_response'):
            adapter.create_item({'name': 'bad-folder-id', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert adapter._sync_ok is False and adapter._index is None

        # Reconcile folder visibility, then clear upstream folders again to test persist_then_session_err.
        st = json.loads(state.read_text())
        st['remote_folders'] = [{'id': '44444444-4444-4444-8444-0000000000a2', 'name': 'agent-created'}]
        state.write_text(json.dumps(st))
        harness.clock.advance(301.0)
        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        st = json.loads(state.read_text())
        st['remote_folders'] = []
        st['folder_mode'] = 'persist_then_session_err'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultLockedError, match='session_invalidated'):
            adapter.create_item({'name': 'persisted-folder-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        logged_f = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged_f) == 1
        assert sum(c == ['create', 'item'] for c in logged_f) == 0
        assert adapter._sync_ok is False and adapter._index is None

        # Next create_item syncs remote -> local, sees the single persisted folder, and creates 0 duplicate folders!
        calls.write_text('')
        created_id = adapter.create_item({'name': 'persisted-folder-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert created_id.startswith('55555555-')
        logged_f2 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged_f2) == 0
        assert len(json.loads(state.read_text())['remote_folders']) == 1

        # 5. I1: Exit 0 malformed output on `bw create item` returns HTTP 503 (never 201) and clears `_sync_ok` + `_index`.
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        for bad_mode in ('malformed_empty', 'malformed_missing_id'):
            adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
            assert adapter._sync_ok is True and adapter._index is not None
            st = json.loads(state.read_text())
            st['item_mode'] = bad_mode
            state.write_text(json.dumps(st))
            resp = harness.service.handle_create(
                peer_ip='127.0.0.1',
                auth_header='Bearer ' + writer,
                content_type='application/json',
                raw_body=json.dumps({'name': f'item-{bad_mode}', 'type': 'login', 'password': 'pw'}).encode(),
            )
            assert resp.status == 503 and resp.body['error']['code'] == 'unavailable'
            assert adapter._sync_ok is False and adapter._index is None
            last_rec = [r for r in harness.read_all_audit_records() if r['operation'] == 'secret_create'][-1]
            assert last_rec['http_status'] == 503
            assert last_rec['reason'] == 'create_malformed_response'
            assert last_rec['outcome'] == 'error'

        # 6. I1: Final audit failure AFTER a committed write returns generic HTTP 503, preserves
        #    pending write_started row, emits write alert with outcome='created', and records
        #    503:audit_unavailable_after_commit metric.
        alert_events = []
        orig_record_write = harness.alerts.record_write
        def capture_write(**kw):
            alert_events.append(kw)
            return orig_record_write(**kw)
        monkeypatch.setattr(harness.alerts, 'record_write', capture_write)

        orig_audit_write = harness.service.audit.write
        write_calls = {'n': 0}
        def fail_second_audit(record):
            write_calls['n'] += 1
            if write_calls['n'] == 1:
                return orig_audit_write(record)  # pending / write_started succeeds
            raise AuditUnavailableError('disk_full_after_commit')
        monkeypatch.setattr(harness.service.audit, 'write', fail_second_audit)

        resp_af = harness.service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=json.dumps({'name': 'committed-then-audit-fails', 'type': 'login', 'password': 'pw'}).encode(),
        )
        assert resp_af.status == 503 and resp_af.body['error']['code'] == 'unavailable'
        assert sum(it['name'] == 'committed-then-audit-fails' for it in json.loads(state.read_text())['remote_items']) == 1
        assert alert_events[-1]['outcome'] == 'created'
        monkeypatch.undo()
        metrics = harness.service.admin_status(peer_uid=os.geteuid())['metrics']['counts_by_status_reason']
        assert metrics.get('503:audit_unavailable_after_commit', 0) >= 1
        pending_rows = [
            r for r in harness.read_all_audit_records()
            if r.get('item_name') == 'committed-then-audit-fails'
        ]
        assert len(pending_rows) == 1 and pending_rows[0]['reason'] == 'write_started'
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_blocker1_and_important2_separate_local_remote_collide_deletion_and_folder_changes(
    harness,
):
    """Review pass 2 B1 + I2 + I4:
    - Separate local vs remote state in fake bw (list reads local; only sync copies remote -> local).
    - External insertion of `collide` in remote within the 300s warm reuse window:
      `POST /v1/secrets/create` for `collide` MUST return 409 conflict with ZERO `bw create item` submissions!
    - External deletion in remote while item is still present in local + warm `_index`:
      `POST /v1/secrets/create` syncs fresh state and succeeds (201) instead of rejecting from stale local cache.
    - Folder rename and folder ambiguity in remote BEFORE cache TTL expiry (t + 10s < 300s):
      renamed folder F is never written to (writes go to new `agent-created` folder G or recreated H),
      and >1 `agent-created` folders fail closed with `ambiguous_folder` and 0 create submissions.
    - ID-less live rows in remote block duplicate creates on fresh sync.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter, FieldSelector

    root = harness.home_dir.parent
    script = root / 'bw-b1-r2'
    state = root / 'b1-r2-state.json'
    calls = root / 'b1-r2-calls.jsonl'
    initial_items = [
        {'id': '11111111-1111-4111-8111-000000000001', 'type': 1, 'name': 'seed', 'login': {'password': 'pw-1'}},
        {'id': '11111111-1111-4111-8111-000000000002', 'type': 1, 'name': 'deleted-upstream', 'login': {'password': 'old-pw'}},
        {'type': 1, 'name': 'Missing-ID-Item', 'login': {'password': 'pw-noid'}},
        {'id': '', 'type': 2, 'name': 'Empty-ID-Note', 'notes': 'K=V'},
        {'id': '', 'type': 1, 'name': 'Trashed-Empty-ID', 'deletedDate': '2026-01-01'},
    ]
    initial_folders = [{'id': 'folder-F', 'name': 'agent-created'}]
    state.write_text(json.dumps({
        'remote_items': initial_items,
        'remote_folders': initial_folders,
        'local_items': [],
        'local_folders': [],
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-b1-r2')
elif a[0] == 'sync':
    st['local_items'] = copy.deepcopy(st['remote_items'])
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['local_items'] if x.get('id') == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "66666666-6666-4666-8666-%012x" % (len(st['remote_folders']) + 1)
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "77777777-7777-4777-8777-%012x" % (len(st['remote_items']) + 1)
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # Populate local profile AND warm _index via fetch_field + initial create.
        assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw-1'
        assert adapter._index is not None and 'deleted-upstream' in adapter._index

        # ID-less live items block duplicates; trashed ID-less item does not.
        with pytest.raises(FileExistsError):
            adapter.create_item({'name': '  missing-id-item ', 'type': 1, 'login': {'password': 'x'}}, timeout_seconds=30.0)
        with pytest.raises(FileExistsError):
            adapter.create_item({'name': 'EMPTY-ID-NOTE', 'type': 2, 'secureNote': {'type': 0}, 'notes': 'x'}, timeout_seconds=30.0)
        adapter.create_item({'name': 'Trashed-Empty-ID', 'type': 1, 'login': {'password': 'ok'}}, timeout_seconds=30.0)

        # Re-warm _index so 'collide' is NOT in local_items or _index, and 'deleted-upstream' IS in local_items and _index.
        assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw-1'
        assert adapter._index is not None
        assert 'collide' not in adapter._index
        assert 'deleted-upstream' in adapter._index

        # 1. B1 `collide`: External writer adds `collide` to REMOTE ONLY (local profile still lacks it!),
        #    well inside the 300s reuse window (advance only 10s).
        harness.clock.advance(10.0)
        st = json.loads(state.read_text())
        st['remote_items'].append({'id': 'ext-collide', 'type': 1, 'name': 'collide', 'login': {'password': 'ext-pw'}})
        assert not any(x.get('name') == 'collide' for x in st['local_items'])
        state.write_text(json.dumps(st))
        calls.write_text('')

        status_c, _, body_c = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'collide', 'type': 'login', 'password': 'our-pw'}).encode(),
            headers=headers,
        )
        assert status_c == 409 and body_c['error']['code'] == 'conflict'
        collide_calls = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'item'] for c in collide_calls) == 0
        assert sum(x.get('name') == 'collide' for x in json.loads(state.read_text())['remote_items']) == 1

        # 2. B1 external deletion with separate local vs remote state:
        #    Re-warm _index so `deleted-upstream` is in both `local_items` and `_index`, then remove it from `remote_items` ONLY!
        assert adapter.fetch_field('deleted-upstream', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'old-pw'
        assert adapter._index is not None and 'deleted-upstream' in adapter._index
        harness.clock.advance(10.0)
        st = json.loads(state.read_text())
        st['remote_items'] = [x for x in st['remote_items'] if x.get('id') != '11111111-1111-4111-8111-000000000002']
        assert any(x.get('name') == 'deleted-upstream' for x in st['local_items'])
        state.write_text(json.dumps(st))
        calls.write_text('')

        status_d, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'deleted-upstream', 'type': 'login', 'password': 'recreated-pw'}).encode(),
            headers=headers,
        )
        assert status_d == 201
        assert adapter.fetch_field('deleted-upstream', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'recreated-pw'

        # 3. I2 folder rename to G before TTL expiry (advance only 10s < 300s!):
        #    Rename F -> 'archived' and add G -> 'agent-created' in REMOTE ONLY while local still has F='agent-created'.
        harness.clock.advance(10.0)
        st = json.loads(state.read_text())
        st['remote_folders'] = [
            {'id': 'folder-F', 'name': 'archived'},
            {'id': 'folder-G', 'name': 'agent-created'},
        ]
        assert st['local_folders'] == [{'id': 'folder-F', 'name': 'agent-created'}]
        state.write_text(json.dumps(st))

        adapter.create_item({'name': 'goes-to-G', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        saved = json.loads(state.read_text())
        item_g = next(x for x in saved['remote_items'] if x.get('name') == 'goes-to-G')
        assert item_g['folderId'] == 'folder-G'

        # 4. I2 folder rename away with NO replacement folder before TTL expiry (advance 5s < 300s):
        harness.clock.advance(5.0)
        st = json.loads(state.read_text())
        st['remote_folders'] = [{'id': 'folder-F', 'name': 'archived'}, {'id': 'folder-G', 'name': 'also-archived'}]
        state.write_text(json.dumps(st))
        adapter.create_item({'name': 'creates-fresh-H', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        saved = json.loads(state.read_text())
        item_h = next(x for x in saved['remote_items'] if x.get('name') == 'creates-fresh-H')
        folder_h = next(f for f in saved['remote_folders'] if f['name'] == 'agent-created')
        assert item_h['folderId'] == folder_h['id'] not in ('folder-F', 'folder-G')

        # 5. I2 folder ambiguity before TTL expiry (advance 5s < 300s):
        harness.clock.advance(5.0)
        st = json.loads(state.read_text())
        st['remote_folders'].append({'id': 'folder-dup', 'name': 'agent-created'})
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='ambiguous_folder'):
            adapter.create_item({'name': 'blocked-by-ambig-folder', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        ambig_calls = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert not any(c[0] == 'create' for c in ambig_calls)
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_blocker3_and_important2_profile_repair_precedence_and_never_replays_create(short_home):
    """BLOCKER 3 + IMPORTANT 2:
    - Post-command after_bw profile repair on `bw create item` NEVER replays `bw create item`
      and NEVER claims ownership of a same-named existing item.
    - In `_run_bw`, `after_bw` profile damage takes precedence over `TimeoutExpired` (`bw_timeout`),
      dropping session, `_sync_ok = False`, and caches.
    """
    from garak.config import ListenerAddress
    from garak.errors import VaultLockedError
    from garak.master import FakeMasterProvider
    from garak.vault import BitwardenCLIAdapter, FieldSelector
    from tests.bw_state_fixtures import bw_authenticated
    from tests.test_bw_profile_guard import ACCOUNT, SERVER_URL, USER_ID, write_private

    root = short_home.parent
    script = root / 'bw-b3'
    state = root / 'b3-state.json'
    calls = root / 'b3-calls.jsonl'
    short_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    short_home.chmod(0o700)
    profile_dir = short_home / 'bw-profile'
    profile_dir.mkdir(mode=0o700, exist_ok=True)
    good_doc = bw_authenticated(user_id=USER_ID, email=ACCOUNT, server=SERVER_URL)
    write_private(profile_dir / 'data.json', json.dumps(good_doc).encode('utf-8'))

    state.write_text(json.dumps({
        'items': [{'id': '11111111-1111-4111-8111-000000000001', 'type': 1, 'name': 'seed', 'login': {'password': 'pw'}}],
        'folders': [{'id': 'folder-1', 'name': 'agent-created'}],
        'corrupt_on_create': False,
        'corrupt_on_create_folder': False,
        'corrupt_and_timeout_on_sync': False,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, os, sys, time
from pathlib import Path
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
appdata = Path(os.environ['BITWARDENCLI_APPDATA_DIR'])
data_path = appdata / 'data.json'
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {SERVER_URL!r}, 'userEmail': {ACCOUNT!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-b3')
elif a[0] == 'sync':
    if st.get('corrupt_and_timeout_on_sync'):
        st['corrupt_and_timeout_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        data_path.write_bytes(b'{{"truncated":')
        os.chmod(data_path, 0o600)
        time.sleep(3.0)
        sys.exit(0)
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "88888888-8888-4888-8888-%012x" % (len(st['folders']) + 1)
    st['folders'].append(obj)
    if st.get('corrupt_on_create_folder'):
        st['corrupt_on_create_folder'] = False
        json.dump(st, open(state_path, 'w'))
        data_path.write_bytes(b'{{"corrupt_folder":')
        os.chmod(data_path, 0o600)
        print(json.dumps(obj))
        sys.exit(0)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = "99999999-9999-4999-8999-%012x" % (len(st['items']) + 1)
    st['items'].append(obj)
    if st.get('corrupt_on_create'):
        st['corrupt_on_create'] = False
        json.dump(st, open(state_path, 'w'))
        # Upstream already committed, then local data.json write truncates!
        data_path.write_bytes(b'{{"corrupt":')
        os.chmod(data_path, 0o600)
        print(json.dumps(obj))
        sys.exit(0)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    clock = FakeClock()
    cfg = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress('127.0.0.1', 18110),),
        allowed_peers=frozenset({'127.0.0.1'}),
        bw_binary=str(script),
        vault_ca_cert=None,
        vault_url=SERVER_URL,
        vault_account=ACCOUNT,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        background_sync_interval_seconds=60.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(cfg, FakeMasterProvider(master='m'), clock=clock)
    adapter.recover_profile_on_startup()
    assert (profile_dir / 'data.json.lkg').exists()

    # Warm session and index.
    adapter.create_item({'name': 'warm', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    assert adapter._session == 'sess-b3' and adapter._sync_ok is True

    # 1. BLOCKER 3: Post-command after_bw repair on bw create item raises VaultLockedError,
    # NEVER replays bw create item, and NEVER claims 201 ownership!
    st = json.loads(state.read_text())
    st['corrupt_on_create'] = True
    state.write_text(json.dumps(st))
    calls.write_text('')
    with pytest.raises(VaultLockedError):
        adapter.create_item({'name': 'no-replay', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
    assert sum(c == ['create', 'item'] for c in logged) == 1
    assert adapter._session is None
    assert adapter._sync_ok is False
    assert adapter._index is None
    assert sum(it['name'] == 'no-replay' for it in json.loads(state.read_text())['items']) == 1
    assert json.loads((profile_dir / 'data.json').read_bytes()) == good_doc  # LKG restored!

    # 1b. Review pass 2 I2: Post-command after_bw repair on `bw create folder` ALSO never replays
    # `bw create folder`, never spawns `bw create item`, and clears session + _sync_ok + _index!
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    st = json.loads(state.read_text())
    st['folders'] = []
    st['corrupt_on_create_folder'] = True
    state.write_text(json.dumps(st))
    calls.write_text('')
    with pytest.raises(VaultLockedError):
        adapter.create_item({'name': 'no-folder-replay-repair', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    logged_folder = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
    assert sum(c == ['create', 'folder'] for c in logged_folder) == 1
    assert sum(c == ['create', 'item'] for c in logged_folder) == 0
    assert adapter._session is None
    assert adapter._sync_ok is False
    assert adapter._index is None
    assert len(json.loads(state.read_text())['folders']) == 1
    assert json.loads((profile_dir / 'data.json').read_bytes()) == good_doc

    # Re-warm adapter for IMPORTANT 2 check.
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    adapter.create_item({'name': 'warm-2', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    assert adapter._session == 'sess-b3' and adapter._sync_ok is True and adapter._index is not None

    # 2. IMPORTANT 2: TimeoutExpired + corrupt data.json in _run_bw gives profile damage precedence
    # over bw_timeout, dropping session, _sync_ok = False, and _index = None.
    st = json.loads(state.read_text())
    st['corrupt_and_timeout_on_sync'] = True
    state.write_text(json.dumps(st))
    with pytest.raises(VaultLockedError, match='profile_repaired'):
        adapter._run_bw(['sync', '--nointeraction'], timeout=0.8, session=adapter._session)
    assert adapter._session is None
    assert adapter._sync_ok is False
    assert adapter._index is None


def test_important5_6_8_pre_spawn_liveness_utf8_surrogates_and_authorize_state_error(harness, monkeypatch):
    """IMPORTANT 5, IMPORTANT 6, IMPORTANT 8:
    - Validate all supplied string fields in handle_create for valid UTF-8 (rejecting lone surrogates)
      before any write_started audit or vault side effects, returning an audited 400.
    - Cover authorize_action inside StateUnavailableError handler in handle_create (and handle_rename).
    - Carry cancel_event and absolute deadline into create_item and rename_item, rechecking both
      after flock + profile-guard protection immediately before _spawn_bw.
    """
    import threading
    from dataclasses import replace
    from garak.errors import StateUnavailableError
    from garak.vault import BitwardenCLIAdapter

    service = harness.service
    writer = service.admin_create_key(
        agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
    )['token']
    service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())

    # --- IMPORTANT 6: Lone UTF-16 surrogates in EVERY supplied string field return audited 400 before side effects ---
    vault = Vault()
    orig_cfg = service.config
    service.vault = vault
    try:
        bad_payloads = [
            b'{"name":"bad\\ud800name","type":"login","password":"ok"}',
            b'{"name":"ok","type":"type\\ud800","password":"ok"}',
            b'{"name":"ok","type":"login","password":"bad\\ud800pw"}',
            b'{"name":"ok","type":"login","password":"ok","username":"bad\\udfffuser"}',
            b'{"name":"ok","type":"login","password":"ok","uri":"https://example.test/\\ud800"}',
            b'{"name":"ok","type":"secure_note","notes":"bad\\ud800notes"}',
        ]
        before_count = len(harness.read_all_audit_records())
        for raw_bad in bad_payloads:
            resp = service.handle_create(
                peer_ip='127.0.0.1',
                auth_header='Bearer ' + writer,
                content_type='application/json',
                raw_body=raw_bad,
            )
            assert resp.status == 400 and resp.body['error']['code'] == 'bad_request'
        assert not vault.items
        new_records = harness.read_all_audit_records()[before_count:]
        create_records = [r for r in new_records if r['operation'] == 'secret_create']
        assert len(create_records) == len(bad_payloads)
        assert all(r['http_status'] == 400 and r['outcome'] == 'denied' and r['reason'] == 'bad_request' for r in create_records)
        assert not any(r.get('reason') == 'write_started' for r in create_records)

        # --- IMPORTANT 8: authorize_action raising StateUnavailableError returns audited 503 ---
        def broken_authorize(_rec, _action):
            raise StateUnavailableError('db_corrupt_during_authorize')

        monkeypatch.setattr(service.keystore, 'authorize_action', broken_authorize)
        valid_raw = json.dumps({'name': 'valid', 'type': 'login', 'password': 'pw'}).encode('utf-8')
        resp_state = service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=valid_raw,
        )
        assert resp_state.status == 503 and resp_state.body['error']['code'] == 'unavailable'
        assert not vault.items
        monkeypatch.undo()

        # --- IMPORTANT 5: cancel_event and deadline rechecked AFTER flock + before_bw right before _spawn_bw ---
        root = harness.home_dir.parent
        script = root / 'bw-i5'
        st_path = root / 'i5-state.json'
        spawned = []
        st_path.write_text(json.dumps({
            'items': [{'id': '11111111-1111-1111-1111-111111111111', 'type': 1, 'name': 'rename-me', 'login': {'password': 'pw'}}],
            'folders': [{'id': 'folder-1', 'name': 'agent-created'}],
        }))
        script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
st = json.load(open({str(st_path)!r}))
a = sys.argv[1:]
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-i5')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] in ('create', 'edit'):
    raise SystemExit('mutation must not spawn!')
''')
        script.chmod(0o700)
        cfg = replace(
            harness.config,
            bw_binary=str(script),
            vault_ca_cert=None,
            fetch_sync_max_age_seconds=300.0,
            item_index_ttl_seconds=600.0,
            min_free_disk_bytes=0,
        )
        cfg.home_dir.chmod(0o700)
        adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        service.config = cfg
        service.vault = adapter

        # Warm session so create's second before_bw("create") is inside _run_bw(["create", "item", ...]).
        from garak.vault import FieldSelector
        assert adapter.fetch_field('rename-me', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'

        real_spawn = adapter._spawn_bw
        def tracking_spawn(args, **kw):
            spawned.append(list(args))
            return real_spawn(args, **kw)
        adapter._spawn_bw = tracking_spawn

        # 5a. cancel_event trips inside _run_bw's before_bw("create") right before _spawn_bw:
        cancel_create = threading.Event()
        real_before_bw = adapter._profile.before_bw
        create_guard_calls = {'n': 0}
        def cancel_on_create_guard(cmd):
            real_before_bw(cmd)
            if cmd == 'create':
                create_guard_calls['n'] += 1
                if create_guard_calls['n'] == 2:
                    # 2nd before_bw("create") is inside _run_bw(["create", "item", ...]) right before _spawn_bw!
                    cancel_create.set()
        adapter._profile.before_bw = cancel_on_create_guard
        resp_c = service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=valid_raw,
            cancel_event=cancel_create,
        )
        assert resp_c.status == 503 and resp_c.body['error']['code'] == 'unavailable'
        assert create_guard_calls['n'] == 2
        assert not any(cmd[:2] == ['create', 'item'] for cmd in spawned)
        assert harness.read_all_audit_records()[-1]['http_status'] == 499

        # 5b. deadline expires inside _run_bw's before_bw("create") right before _spawn_bw:
        expire_guard_calls = {'n': 0}
        def expire_on_create_guard(cmd):
            real_before_bw(cmd)
            if cmd == 'create':
                expire_guard_calls['n'] += 1
                if expire_guard_calls['n'] == 2:
                    harness.clock.advance(200.0)
        adapter._profile.before_bw = expire_on_create_guard
        resp_d = service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=valid_raw,
        )
        assert resp_d.status == 503
        assert expire_guard_calls['n'] == 2
        assert not any(cmd[:2] == ['create', 'item'] for cmd in spawned)
        assert harness.read_all_audit_records()[-1]['reason'] == 'read_timeout'

        # 5c. cancel_event trips inside before_bw("edit") in handle_rename right before _spawn_bw:
        cancel_rename = threading.Event()
        def cancel_on_edit_guard(cmd):
            real_before_bw(cmd)
            if cmd == 'edit':
                cancel_rename.set()
        adapter._profile.before_bw = cancel_on_edit_guard
        resp_rc = service.handle_rename(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=json.dumps({'name': 'rename-me', 'new_name': 'renamed'}).encode('utf-8'),
            cancel_event=cancel_rename,
        )
        assert resp_rc.status == 503
        assert not any(cmd[:2] == ['edit', 'item'] for cmd in spawned)
        rename_audit = [r for r in harness.read_all_audit_records() if r['operation'] == 'rename'][-1]
        assert rename_audit['http_status'] == 499 and rename_audit['outcome'] == 'error'

        # 5d. deadline expires inside before_bw("edit") in handle_rename right before _spawn_bw:
        def expire_on_edit_guard(cmd):
            real_before_bw(cmd)
            if cmd == 'edit':
                harness.clock.advance(200.0)
        adapter._profile.before_bw = expire_on_edit_guard
        resp_rd = service.handle_rename(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=json.dumps({'name': 'rename-me', 'new_name': 'renamed'}).encode('utf-8'),
        )
        assert resp_rd.status == 503
        assert not any(cmd[:2] == ['edit', 'item'] for cmd in spawned)
        assert [r for r in harness.read_all_audit_records() if r['operation'] == 'rename'][-1]['reason'] == 'read_timeout'
    finally:
        service.vault = harness.vault
        service.config = orig_cfg


def test_round4_blocker1_durable_pending_mutation_ledger_blocks_until_reconciled(
    harness,
):
    """Review pass 4 BLOCKER 1 (B2/I2):
    - When `reveal_pending_on_sync=False` across multiple successful syncs AND across adapter
      restart, uncertain `bw create item` submissions (mixed session error, timeout, 502) and
      uncertain `bw create folder` submissions fail closed with HTTP 503 (`pending_mutation_unreconciled`)
      and submit ZERO additional `bw create` commands.
    - When `reveal_pending_on_sync=True`, fresh `bw sync` + `bw list` reconciles the durable
      mode-0600 value-free ledger cleanly with 1 total submission across the entire sequence.
    """
    import stat
    from dataclasses import replace
    from garak.errors import VaultLockedError, VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter, FieldSelector
    from tests.conftest import LeakScanner

    root = harness.home_dir.parent
    script = root / 'bw-r4-b1'
    state = root / 'r4-b1-state.json'
    calls = root / 'r4-b1-calls.jsonl'
    secret_pw = 'fixture-r4-b1-secret-pw-9941'
    secret_user = 'fixture-r4-b1-user-9942'
    state.write_text(json.dumps({
        'remote_items': [
            {
                'id': '10101010-1010-4010-8010-000000000001',
                'type': 1,
                'name': 'seed',
                'login': {'password': 'seed-pw'},
            }
        ],
        'remote_folders': [
            {'id': '20202020-2020-4020-8020-000000000001', 'name': 'agent-created'}
        ],
        'pending_remote_items': [],
        'pending_remote_folders': [],
        'reveal_pending_on_sync': False,
        'reveal_pending_folders_on_sync': False,
        'local_items': [],
        'local_folders': [],
        'item_mode': 'ok',
        'folder_mode': 'ok',
        'seq': 10,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys, time
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r4-b1')
elif a[0] == 'sync':
    if st.get('reveal_pending_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    if st.get('reveal_pending_folders_on_sync') and st.get('pending_remote_folders'):
        st['remote_folders'].extend(st['pending_remote_folders'])
        st['pending_remote_folders'] = []
    st['local_items'] = copy.deepcopy(st['remote_items'])
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"20202020-2020-4020-8020-{{st['seq']:012x}}"
    fmode = st.get('folder_mode', 'ok')
    st['folder_mode'] = 'ok'
    if fmode == 'delayed_session_err':
        st['pending_remote_folders'].append(copy.deepcopy(obj))
        st['reveal_pending_folders_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502; invalid session key\\n')
        sys.exit(1)
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"10101010-1010-4010-8010-{{st['seq']:012x}}"
    mode = st.get('item_mode', 'ok')
    st['item_mode'] = 'ok'
    if mode == 'mixed_session_key_delayed':
        st['pending_remote_items'].append(copy.deepcopy(obj))
        st['reveal_pending_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway; invalid session key state\\n')
        sys.exit(1)
    if mode == 'timeout_delayed':
        st['pending_remote_items'].append(copy.deepcopy(obj))
        st['reveal_pending_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        time.sleep(3.0)
        sys.exit(0)
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # --- 1. Mixed session error with reveal_pending_on_sync=False across multiple syncs & restart ---
        st = json.loads(state.read_text())
        st['item_mode'] = 'mixed_session_key_delayed'
        state.write_text(json.dumps(st))
        calls.write_text('')

        status_1, _, body_1 = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': 'mixed-err-item',
                'type': 'login',
                'username': secret_user,
                'password': secret_pw,
            }).encode(),
            headers=headers,
        )
        assert status_1 == 503 and body_1['error']['code'] == 'unavailable'
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1

        # Verify durable mode-0600 value-free ledger schema & privacy.
        ledger_path = cfg.pending_mutations_path
        assert ledger_path.exists()
        assert stat.S_IMODE(ledger_path.stat().st_mode) == 0o600
        ledger_doc = json.loads(ledger_path.read_text('utf-8'))
        expected_keys = {'vault_scope', 'kind', 'key', 'request_id', 'phase', 'status', 'updated_at'}
        assert len(ledger_doc['reservations']) == 1
        assert set(ledger_doc['reservations'][0].keys()) == expected_keys
        assert ledger_doc['reservations'][0]['kind'] == 'item'
        assert ledger_doc['reservations'][0]['key'] == 'mixed-err-item'
        assert ledger_doc['reservations'][0]['phase'] == 'item_spawned'
        assert ledger_doc['reservations'][0]['status'] == 'unresolved'
        assert ledger_doc['reservations'][0]['request_id'] == body_1['request_id']

        # Sync #1 & #2 with reveal_pending_on_sync STILL False: 0 duplicate create submissions!
        assert adapter.fetch_field(
            'seed', FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536,
        ) == 'seed-pw'
        calls.write_text('')
        for attempt_name in ('MIXED-ERR-ITEM', '  mixed-err-item  '):
            st_r, _, b_r = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': attempt_name, 'type': 'login', 'password': secret_pw}).encode(),
                headers=headers,
            )
            assert st_r == 503 and b_r['error']['code'] == 'unavailable'
            last_audit = [r for r in harness.read_all_audit_records() if r['operation'] == 'secret_create'][-1]
            assert last_audit['reason'] == 'pending_mutation_unreconciled'
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0

        # Adapter restart with reveal_pending_on_sync STILL False: STILL fails closed with 0 create submissions!
        adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter
        calls.write_text('')
        st_restart, _, b_restart = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'mixed-err-item', 'type': 'login', 'password': secret_pw}).encode(),
            headers=headers,
        )
        assert st_restart == 503 and b_restart['error']['code'] == 'unavailable'
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0

        # An unrelated item name is NOT blocked while mixed-err-item is unresolved (folder already exists).
        st_other, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'unrelated-clean-item', 'type': 'login', 'password': secret_pw}).encode(),
            headers=headers,
        )
        assert st_other == 201

        # Flip reveal_pending_on_sync = True: fresh sync reconciles reservation and rejects duplicate with 409 (1 total submission)!
        st = json.loads(state.read_text())
        st['reveal_pending_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        st_rec, _, b_rec = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'MIXED-ERR-ITEM', 'type': 'login', 'password': secret_pw}).encode(),
            headers=headers,
        )
        assert st_rec == 409 and b_rec['error']['code'] == 'conflict'
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0
        final_state = json.loads(state.read_text())
        assert sum(it['name'].casefold() == 'mixed-err-item' for it in final_state['remote_items']) == 1
        assert final_state['pending_remote_items'] == []
        ledger_after = json.loads(ledger_path.read_text('utf-8'))
        assert ledger_after['reservations'] == []
        orig_req_entry = next(r for r in ledger_after['requests'] if r['request_id'] == body_1['request_id'])
        assert orig_req_entry['phase'] == 'item_reconciled' and orig_req_entry['status'] == 'reconciled'

        # --- 2. Timeout + adapter restart with reveal_pending_on_sync=False across multiple syncs ---
        st = json.loads(state.read_text())
        st['item_mode'] = 'timeout_delayed'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='bw_timeout'):
            adapter.create_item(
                {'name': 'timed-out-item', 'type': 1, 'login': {'password': secret_pw}},
                timeout_seconds=5.0,
                deadline=harness.clock.monotonic() + 1.2,
            )
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1

        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        calls.write_text('')
        for _ in range(2):
            with pytest.raises(VaultUnavailableError, match='pending_mutation_unreconciled'):
                restarted.create_item(
                    {'name': 'TIMED-OUT-ITEM', 'type': 1, 'login': {'password': secret_pw}},
                    timeout_seconds=30.0,
                )
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0

        st = json.loads(state.read_text())
        st['reveal_pending_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(FileExistsError):
            restarted.create_item(
                {'name': 'timed-out-item', 'type': 1, 'login': {'password': secret_pw}},
                timeout_seconds=30.0,
            )
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0
        assert sum(it['name'] == 'timed-out-item' for it in json.loads(state.read_text())['remote_items']) == 1
        assert json.loads(ledger_path.read_text('utf-8'))['reservations'] == []

        # --- 3. Folder delayed visibility (`__agent_folder__`) blocks even DIFFERENT item requests across restart ---
        st = json.loads(state.read_text())
        st['remote_folders'] = []
        st['folder_mode'] = 'delayed_session_err'
        state.write_text(json.dumps(st))
        calls.write_text('')
        with pytest.raises(VaultLockedError, match='session_invalidated'):
            restarted.create_item(
                {'name': 'folder-waiter-1', 'type': 1, 'login': {'password': secret_pw}},
                timeout_seconds=30.0,
            )
        folder_calls_1 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in folder_calls_1) == 1
        assert sum(c == ['create', 'item'] for c in folder_calls_1) == 0

        # Restart adapter while reveal_pending_folders_on_sync is STILL False: even DIFFERENT item names fail closed!
        restarted_2 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_2
        calls.write_text('')
        for candidate_item in ('folder-waiter-2', 'folder-waiter-1'):
            st_f, _, b_f = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': candidate_item, 'type': 'login', 'password': secret_pw}).encode(),
                headers=headers,
            )
            assert st_f == 503 and b_f['error']['code'] == 'unavailable'
        assert sum(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines()) == 0

        # Flip reveal_pending_folders_on_sync = True: reconciles single folder (0 new folder creates) and creates item!
        st = json.loads(state.read_text())
        st['reveal_pending_folders_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        st_ok, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'folder-waiter-1', 'type': 'login', 'password': secret_pw}).encode(),
            headers=headers,
        )
        assert st_ok == 201
        reconciled_calls = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in reconciled_calls) == 0
        assert sum(c == ['create', 'item'] for c in reconciled_calls) == 1
        assert len(json.loads(state.read_text())['remote_folders']) == 1
        post_create_res = json.loads(ledger_path.read_text('utf-8'))['reservations']
        assert len(post_create_res) == 1
        assert post_create_res[0]['kind'] == 'item'
        assert post_create_res[0]['key'] == 'folder-waiter-1'
        assert post_create_res[0]['phase'] == 'item_created'
        assert post_create_res[0]['status'] == 'committed'
        harness.clock.advance(301.0)
        restarted_2.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        assert json.loads(ledger_path.read_text('utf-8'))['reservations'] == []

        # Zero secret, username, or vault account email in any state/audit/alert file on disk.
        scanner = LeakScanner(sentinels=[secret_pw, secret_user, cfg.vault_account])
        scanner.scan_tree(cfg.home_dir)
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round4_blocker2_strict_cli_create_validation_and_zero_audit_disclosure(
    harness,
):
    """Review pass 4 BLOCKER 2 (I1 audit disclosure & strict CLI response validation):
    - `GarakService.handle_create` NEVER persists `item_id` or raw subprocess fields in audit records.
    - `bw create item` and `bw create folder` parse the ENTIRE stripped stdout as a single JSON object,
      require canonical UUID `id`, exact `name` match, and expected `type`/`object` attribution.
    - Adversarial `bw create item` and `bw create folder` responses carrying a synthetic secret in `id`
      (or in leading/trailing lines, duplicate keys, wrong name, missing name, or wrong type) return
      generic HTTP 503 `unavailable` and NEVER leak the synthetic secret to HTTP responses, audit logs,
      alerts, metrics, or durable state files.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter
    from tests.conftest import LeakScanner

    root = harness.home_dir.parent
    script = root / 'bw-r4-b2'
    state = root / 'r4-b2-state.json'
    synthetic_secret = 'SYNTHETIC-LOGIN-SECRET-NEVER-PERSIST-88271'
    valid_folder_uuid = 'aaaaaaaa-bbbb-4ccc-8ddd-000000000001'
    valid_item_uuid = 'bbbbbbbb-cccc-4ddd-8eee-000000000002'
    state.write_text(json.dumps({
        'folders': [{'id': valid_folder_uuid, 'name': 'agent-created'}],
        'items': [],
        'raw_folder_stdout': None,
        'raw_item_stdout': None,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r4-b2')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'create' and a[1] == 'folder':
    raw = st.get('raw_folder_stdout')
    st['raw_folder_stdout'] = None
    json.dump(st, open(state_path, 'w'))
    if raw is not None:
        sys.stdout.write(raw)
        sys.exit(0)
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = {valid_folder_uuid!r}
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    raw = st.get('raw_item_stdout')
    st['raw_item_stdout'] = None
    json.dump(st, open(state_path, 'w'))
    if raw is not None:
        sys.stdout.write(raw)
        sys.exit(0)
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = {valid_item_uuid!r}
    st['items'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    alert_events = []
    orig_notifier = harness.alerts.notifier
    harness.alerts.notifier = alert_events.append
    harness.alerts._start_delivery_worker()
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # 1. Valid 201 create succeeds AND never writes `item_id` into audit records.
        st_ok, _, b_ok = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'clean-uuid-item', 'type': 'login', 'password': synthetic_secret}).encode(),
            headers=headers,
        )
        assert st_ok == 201 and set(b_ok.keys()) == {'request_id'}
        ok_audits = [
            r for r in harness.read_all_audit_records()
            if r['operation'] == 'secret_create' and r.get('item_name') == 'clean-uuid-item'
        ]
        assert all('item_id' not in r for r in ok_audits)
        assert valid_item_uuid not in json.dumps(ok_audits)

        # 2. Adversarial `bw create item` exit-0 payloads (including synthetic secret in `id`):
        malformed_item_cases = [
            ('secret-in-id', json.dumps({'id': synthetic_secret, 'name': 'adv-1', 'type': 1})),
            ('leading-warning', f'Warning: {synthetic_secret}\n' + json.dumps({'id': valid_item_uuid, 'name': 'adv-2', 'type': 1})),
            ('trailing-stream', json.dumps({'id': valid_item_uuid, 'name': 'adv-3', 'type': 1}) + f'\n{{"extra":"{synthetic_secret}"}}'),
            ('missing-name', json.dumps({'id': valid_item_uuid, 'type': 1})),
            ('wrong-name', json.dumps({'id': valid_item_uuid, 'name': 'different-item', 'type': 1})),
            ('wrong-type', json.dumps({'id': valid_item_uuid, 'name': 'adv-6', 'type': 2})),
            ('wrong-object', json.dumps({'object': 'folder', 'id': valid_item_uuid, 'name': 'adv-7', 'type': 1})),
            ('dup-json-key', f'{{"id":"{synthetic_secret}","id":"{valid_item_uuid}","name":"adv-8","type":1}}'),
        ]
        for idx, (_label, bad_stdout) in enumerate(malformed_item_cases, start=1):
            item_name = f'adv-{idx}'
            st = json.loads(state.read_text())
            st['raw_item_stdout'] = bad_stdout
            state.write_text(json.dumps(st))
            code, _, resp_body = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': item_name, 'type': 'login', 'password': synthetic_secret}).encode(),
                headers=headers,
            )
            assert code == 503, _label
            assert resp_body == {'error': {'code': 'unavailable'}, 'request_id': resp_body['request_id']}
            assert synthetic_secret not in json.dumps(resp_body)
            rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == resp_body['request_id']][-1]
            assert rec['http_status'] == 503 and rec['reason'] == 'create_malformed_response'
            assert 'item_id' not in rec

        # 3. Adversarial `bw create folder` exit-0 payloads (including synthetic secret in `id`):
        malformed_folder_cases = [
            json.dumps({'id': synthetic_secret, 'name': 'agent-created'}),
            json.dumps({'id': valid_folder_uuid}),
            json.dumps({'id': valid_folder_uuid, 'name': 'other-folder'}),
            f'Warning: {synthetic_secret}\n' + json.dumps({'id': valid_folder_uuid, 'name': 'agent-created'}),
            json.dumps({'id': valid_folder_uuid, 'name': 'agent-created'}) + '\n{}',
        ]
        for f_idx, bad_f_stdout in enumerate(malformed_folder_cases, start=1):
            st = json.loads(state.read_text())
            st['folders'] = []
            st['raw_folder_stdout'] = bad_f_stdout
            state.write_text(json.dumps(st))
            code_f, _, body_f = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': f'adv-folder-{f_idx}', 'type': 'login', 'password': synthetic_secret}).encode(),
                headers=headers,
            )
            assert code_f == 503
            assert body_f == {'error': {'code': 'unavailable'}, 'request_id': body_f['request_id']}
            # Restore folder visibility so `__agent_folder__` reconciles cleanly before next case.
            st = json.loads(state.read_text())
            st['folders'] = [{'id': valid_folder_uuid, 'name': 'agent-created'}]
            state.write_text(json.dumps(st))
            adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)

        # 4. Assert synthetic secret NEVER appears in audit logs, alerts, metrics, or durable state files.
        audit_blob = json.dumps(harness.read_all_audit_records())
        alerts_blob = json.dumps(harness.alerts.list_alerts()) + json.dumps(alert_events)
        metrics_blob = json.dumps(harness.service.admin_status(peer_uid=os.geteuid()))
        assert synthetic_secret not in audit_blob
        assert synthetic_secret not in alerts_blob
        assert synthetic_secret not in metrics_blob
        scanner = LeakScanner(sentinels=[synthetic_secret])
        scanner.scan_tree(cfg.home_dir)
    finally:
        harness.alerts.notifier = orig_notifier
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round4_important2_mutation_phases_cancel_between_mutations_and_post_edit_refresh_failure(
    harness, monkeypatch
):
    """Review pass 4 IMPORTANT 2 (I1 mutation phase):
    - Cancellation after `bw create folder` succeeds and before `bw create item` spawns records
      `cancelled_after_folder_create` (NOT `cancelled_before_write`) in both audit/metrics and
      the durable per-request ledger, without spawning `bw create item`.
    - Post-edit refresh failure after a confirmed `bw edit item` records `edit_committed_refresh_failed`
      in both audit/metrics and the durable per-request ledger.
    - When final audit fails after a committed write, the durable per-request ledger distinguishes
      committed mutations (`item_created` / `edit_reconciled`) from pre-spawn failures (`pre_spawn`).
    """
    import threading
    from dataclasses import replace
    from garak.errors import AuditUnavailableError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r4-i2'
    state = root / 'r4-i2-state.json'
    calls = root / 'r4-i2-calls.jsonl'
    rename_uuid = 'cccccccc-dddd-4eee-8fff-000000000001'
    state.write_text(json.dumps({
        'remote_items': [
            {'id': rename_uuid, 'type': 1, 'name': 'orig-name', 'login': {'password': 'pw-r4'}}
        ],
        'remote_folders': [],
        'local_items': [],
        'local_folders': [],
        'fail_sync_after_edit': False,
        'edited': False,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r4-i2')
elif a[0] == 'sync':
    if st.get('fail_sync_after_edit') and st.get('edited'):
        st['fail_sync_after_edit'] = False
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway during post-edit sync\\n')
        sys.exit(1)
    st['local_items'] = copy.deepcopy(st['remote_items'])
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['local_items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"dddddddd-eeee-4fff-8000-{{st['seq']:012x}}"
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"eeeeeeee-ffff-4000-8111-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    st['remote_items'] = [obj if it['id'] == a[2] else it for it in st['remote_items']]
    st['edited'] = True
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())

        # 1. Cancellation AFTER `bw create folder` succeeds and BEFORE `bw create item` spawns:
        cancel_between = threading.Event()
        real_spawn = adapter._spawn_bw

        def cancel_right_after_folder_create(args, **kw):
            res = real_spawn(args, **kw)
            if args[:2] == ['create', 'folder']:
                cancel_between.set()
            return res

        adapter._spawn_bw = cancel_right_after_folder_create
        calls.write_text('')
        try:
            resp_cancel = harness.service.handle_create(
                peer_ip='127.0.0.1',
                auth_header='Bearer ' + writer,
                content_type='application/json',
                raw_body=json.dumps({'name': 'cancelled-mid-create', 'type': 'login', 'password': 'pw'}).encode(),
                cancel_event=cancel_between,
            )
        finally:
            adapter._spawn_bw = real_spawn

        assert resp_cancel.status == 503 and resp_cancel.body['error']['code'] == 'unavailable'
        logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged) == 1
        assert sum(c == ['create', 'item'] for c in logged) == 0
        cancel_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == resp_cancel.body['request_id']
        ][-1]
        assert cancel_audit['http_status'] == 499
        assert cancel_audit['reason'] == 'cancelled_after_folder_create'
        assert cancel_audit['mutation_phase'] == 'cancelled_after_folder_create'
        ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert [
            (r['kind'], r['phase'], r['status']) for r in ledger['reservations']
        ] == [('folder', 'folder_created', 'committed')]
        assert ledger['reservations'][0]['target_id'] == json.loads(state.read_text())['remote_folders'][0]['id']
        req_cancel = next(r for r in ledger['requests'] if r['request_id'] == resp_cancel.body['request_id'])
        assert req_cancel['phase'] == 'cancelled_after_folder_create'
        assert req_cancel['status'] == 'aborted'
        metrics = harness.service.admin_status(peer_uid=os.geteuid())['metrics']['counts_by_status_reason']
        assert metrics.get('499:cancelled_after_folder_create', 0) == 1

        # 2. Post-edit refresh failure AFTER confirmed `bw edit item` records `edit_committed_refresh_failed`:
        st = json.loads(state.read_text())
        st['fail_sync_after_edit'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        resp_ren = harness.service.handle_rename(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=json.dumps({'name': 'orig-name', 'new_name': 'committed-new-name'}).encode(),
        )
        assert resp_ren.status == 503 and resp_ren.body['error']['code'] == 'unavailable'
        ren_calls = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['edit', 'item'] for c in ren_calls) == 1
        assert adapter._sync_ok is False and adapter._index is None
        ren_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == resp_ren.body['request_id']
        ][-1]
        assert ren_audit['http_status'] == 503
        assert ren_audit['reason'] == 'edit_committed_refresh_failed'
        assert ren_audit['mutation_phase'] == 'edit_committed_refresh_failed'
        assert ren_audit['vault_reason'] == 'sync_failed'
        ledger_ren = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        req_ren = next(r for r in ledger_ren['requests'] if r['request_id'] == resp_ren.body['request_id'])
        assert req_ren['kind'] == 'rename'
        assert req_ren['key'] == rename_uuid
        assert req_ren['phase'] == 'edit_committed_refresh_failed'
        assert req_ren['status'] == 'committed'
        metrics_ren = harness.service.admin_status(peer_uid=os.geteuid())['metrics']['counts_by_status_reason']
        assert metrics_ren.get('503:edit_committed_refresh_failed', 0) == 1

        # 3. Even when final audit.write fails after commit, durable per-request ledger records `item_created` / `committed`.
        orig_audit_write = harness.service.audit.write
        audit_n = {'n': 0}

        def fail_final_audit(record):
            audit_n['n'] += 1
            if audit_n['n'] == 1:
                return orig_audit_write(record)
            raise AuditUnavailableError('disk_full_after_commit')

        monkeypatch.setattr(harness.service.audit, 'write', fail_final_audit)
        resp_commit_no_audit = harness.service.handle_create(
            peer_ip='127.0.0.1',
            auth_header='Bearer ' + writer,
            content_type='application/json',
            raw_body=json.dumps({'name': 'durable-phase-after-audit-fail', 'type': 'login', 'password': 'pw'}).encode(),
        )
        monkeypatch.undo()
        assert resp_commit_no_audit.status == 503
        ledger_final = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        req_committed = next(
            r for r in ledger_final['requests']
            if r['request_id'] == resp_commit_no_audit.body['request_id']
        )
        assert req_committed['phase'] == 'item_created' and req_committed['status'] == 'committed'
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round5_blocker1_edit_committed_ledger_failure_invalidates_freshness_and_preserves_commit_audit(
    harness,
):
    """Review pass 5 BLOCKER 1:
    - Immediately after `bw edit item` confirms success, clear `_sync_ok` / sync freshness and
      invalidate read caches BEFORE calling any fallible ledger save (`edit_committed`).
    - Injecting `pending_mutation_ledger_failed` only at `edit_committed` write preserves the known
      commit in the failure audit (`edit_committed_ledger_failed`), and a subsequent fetch for the
      old name performs a fresh `bw sync` and NEVER releases the renamed secret under its old name.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r5-b1'
    state = root / 'r5-b1-state.json'
    calls = root / 'r5-b1-calls.jsonl'
    item_uuid = '11111111-2222-4333-8444-000000000501'
    renamed_secret = 'RENAMED-SECRET-NEVER-RELEASE-UNDER-OLD-NAME-501'
    state.write_text(json.dumps({
        'remote_items': [
            {
                'id': item_uuid,
                'type': 1,
                'name': 'old-secret-name',
                'login': {'username': 'alice', 'password': renamed_secret},
            }
        ],
        'local_items': [],
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r5-b1')
elif a[0] == 'sync':
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_items']))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    # Commit ONLY to remote_items; local_items remains stale ("old-secret-name") until a fresh sync runs!
    st['remote_items'] = [obj if it['id'] == a[2] else it for it in st['remote_items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        sync_health_max_age_seconds=300.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # 1. Warm sync freshness and name->UUID index by fetching old-secret-name.
        st_warm, _, b_warm = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'old-secret-name'}).encode(),
            headers=headers,
        )
        assert st_warm == 200 and b_warm['value'] == renamed_secret
        assert adapter._sync_ok is True
        assert adapter._index is not None and adapter._index.get('old-secret-name') == [item_uuid]

        # 2. Inject `pending_mutation_ledger_failed` ONLY at `edit_committed` ledger write!
        real_record_phase = adapter._record_request_phase_locked

        def fail_only_edit_committed(*, kind, key, request_id, phase, status):
            if phase == 'edit_committed':
                raise VaultUnavailableError('pending_mutation_ledger_failed')
            return real_record_phase(
                kind=kind, key=key, request_id=request_id, phase=phase, status=status
            )

        adapter._record_request_phase_locked = fail_only_edit_committed
        calls.write_text('')
        try:
            st_ren, _, b_ren = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps({'name': 'old-secret-name', 'new_name': 'new-secret-name'}).encode(),
                headers=headers,
            )
        finally:
            adapter._record_request_phase_locked = real_record_phase

        assert st_ren == 503 and b_ren['error']['code'] == 'unavailable'
        ren_cmds = [json.loads(x) for x in calls.read_text().splitlines()]
        assert sum(cmd[:2] == ['edit', 'item'] for cmd in ren_cmds) == 1
        # Sync freshness and read caches were cleared BEFORE the fallible edit_committed ledger save!
        assert adapter._sync_ok is False
        assert adapter._index is None
        # Local snapshot in fake bw is STILL stale ("old-secret-name") because post-edit sync did not run.
        assert json.loads(state.read_text())['local_items'][0]['name'] == 'old-secret-name'
        assert json.loads(state.read_text())['remote_items'][0]['name'] == 'new-secret-name'

        # Failure audit preserves the known commit!
        ren_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == b_ren['request_id']
        ][-1]
        assert ren_audit['http_status'] == 503
        assert ren_audit['reason'] == 'edit_committed_ledger_failed'
        assert ren_audit['mutation_phase'] == 'edit_committed_ledger_failed'
        assert ren_audit['vault_reason'] == 'pending_mutation_ledger_failed'

        # 3. Subsequent fetch for `old-secret-name` MUST run a fresh `bw sync` and NEVER release the secret!
        calls.write_text('')
        st_old, _, b_old = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'old-secret-name'}).encode(),
            headers=headers,
        )
        fetch_cmds = [json.loads(x) for x in calls.read_text().splitlines()]
        assert fetch_cmds[0] == ['sync', '--nointeraction']
        assert st_old == 404 and b_old['error']['code'] == 'not_found'
        assert renamed_secret not in json.dumps(b_old)

        # Explicit item_id fetch under old name is also rejected (404 not_found).
        st_old_id, _, b_old_id = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'old-secret-name', 'item_id': item_uuid}).encode(),
            headers=headers,
        )
        assert st_old_id == 404 and b_old_id['error']['code'] == 'not_found'
        assert renamed_secret not in json.dumps(b_old_id)

        # Fetching under `new-secret-name` succeeds cleanly.
        st_new, _, b_new = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'new-secret-name'}).encode(),
            headers=headers,
        )
        assert st_new == 200 and b_new['value'] == renamed_secret
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round5_blocker2_service_rename_blocks_unresolved_item_reservations_across_restart(
    harness,
):
    """Review pass 5 BLOCKER 2 (service integration):
    - HTTP `/v1/secrets/rename` (both name-based and explicit `item_id`) across adapter restart
      aborts with HTTP 503 (`pending_mutation_unreconciled`) and 0 edits while an unresolved `"item"`
      reservation exists for the normalized destination name, then returns HTTP 409 `target_name_exists`
      once revealed.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r5-b2-svc'
    state = root / 'r5-b2-svc-state.json'
    calls = root / 'r5-b2-svc-calls.jsonl'
    id_a = '22222222-3333-4444-8555-000000000601'
    id_b = '22222222-3333-4444-8555-000000000602'
    state.write_text(json.dumps({
        'remote_items': [
            {'id': id_a, 'type': 1, 'name': 'svc-src-a', 'login': {'password': 'pw-a'}},
            {'id': id_b, 'type': 1, 'name': 'svc-src-b', 'login': {'password': 'pw-b'}},
        ],
        'remote_folders': [{'id': '33333333-4444-4555-8666-000000000001', 'name': 'agent-created'}],
        'pending_remote_items': [],
        'reveal_pending_on_sync': False,
        'local_items': [],
        'local_folders': [],
        'delayed_create': True,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r5-b2-svc')
elif a[0] == 'sync':
    if st.get('reveal_pending_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    st['local_items'] = copy.deepcopy(st['remote_items'])
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = '44444444-5555-4666-8777-000000000699'
    if st.get('delayed_create'):
        st['delayed_create'] = False
        st['pending_remote_items'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502; invalid session key\\n')
        sys.exit(1)
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    st['remote_items'] = [obj if it['id'] == a[2] else it for it in st['remote_items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        st_c, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'reserved-dest', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_c == 503

        # Restart adapter while `reserved-dest` remains unrevealed.
        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        calls.write_text('')

        for payload in (
            {'name': 'svc-src-a', 'new_name': '  RESERVED-DEST  '},
            {'name': 'svc-src-b', 'new_name': 'RESERVED-DEST', 'item_id': id_b},
        ):
            code, _, body = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps(payload).encode(),
                headers=headers,
            )
            assert code == 503 and body['error']['code'] == 'unavailable'
            rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == body['request_id']][-1]
            assert rec['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'edit' for x in calls.read_text().splitlines())

        # Reveal `reserved-dest` on sync -> both name-based and explicit `item_id` return 409 target_name_exists with 0 edits.
        st = json.loads(state.read_text())
        st['reveal_pending_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        for payload in (
            {'name': 'svc-src-a', 'new_name': '  RESERVED-DEST  '},
            {'name': 'svc-src-b', 'new_name': 'RESERVED-DEST', 'item_id': id_b},
        ):
            code, _, body = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps(payload).encode(),
                headers=headers,
            )
            assert code == 409 and body['error']['code'] == 'target_name_exists'
        assert not any(json.loads(x)[0] == 'edit' for x in calls.read_text().splitlines())
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round5_important1_post_hook_cancel_and_deadline_recheck_before_popen(
    harness,
):
    """Review pass 5 IMPORTANT 1:
    - Recheck cancellation and remaining deadline budget immediately AFTER the pre-spawn ledger hook
      returns, right before `Popen`.
    - When cancelled or expired inside/after the hook (folder create, item create before/after folder
      create, rename edit), run `on_never_spawned()` cleanup (clearing the just-added unresolved
      reservation while preserving `cancelled_after_folder_create` / `aborted_after_folder_create`
      when applicable) and do NOT spawn `bw`.
    - When the hook consumes part of the budget without expiring, clamp the child's timeout to the
      true post-hook remaining deadline.
    """
    import threading
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r5-i1'
    state = root / 'r5-i1-state.json'
    calls = root / 'r5-i1-calls.jsonl'
    rename_id = '55555555-6666-4777-8888-000000000701'
    folder_id = '66666666-7777-4888-8999-000000000701'
    state.write_text(json.dumps({
        'folders': [],
        'items': [{'id': rename_id, 'type': 1, 'name': 'hook-rename-src', 'login': {'password': 'pw'}}],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r5-i1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"66666666-7777-4888-8999-{{st['seq']:012x}}"
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"77777777-8888-4999-8aaa-{{st['seq']:012x}}"
    st['items'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    st['items'] = [obj if it['id'] == a[2] else it for it in st['items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())

        real_record_res = adapter._record_spawn_reservation_locked
        real_record_phase = adapter._record_request_phase_locked

        # --- 1. Folder create hook (`folder_spawned`): cancel & deadline expiry ---
        for mode in ('cancel', 'expire'):
            st = json.loads(state.read_text())
            st['folders'] = []
            state.write_text(json.dumps(st))
            cancel_ev = threading.Event()

            def trip_in_folder_hook(*, kind, key, request_id, phase, _mode=mode, _ev=cancel_ev):
                real_record_res(kind=kind, key=key, request_id=request_id, phase=phase)
                if kind == 'folder' and phase == 'folder_spawned':
                    if _mode == 'cancel':
                        _ev.set()
                    else:
                        harness.clock.advance(200.0)

            adapter._record_spawn_reservation_locked = trip_in_folder_hook
            calls.write_text('')
            try:
                resp = harness.service.handle_create(
                    peer_ip='127.0.0.1',
                    auth_header='Bearer ' + writer,
                    content_type='application/json',
                    raw_body=json.dumps({'name': f'folder-hook-{mode}', 'type': 'login', 'password': 'pw'}).encode(),
                    cancel_event=cancel_ev,
                )
            finally:
                adapter._record_spawn_reservation_locked = real_record_res

            assert resp.status == 503
            logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
            assert sum(c == ['create', 'folder'] for c in logged) == 0
            assert sum(c == ['create', 'item'] for c in logged) == 0
            ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert ledger['reservations'] == []
            audit_rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == resp.body['request_id']][-1]
            if mode == 'cancel':
                assert audit_rec['http_status'] == 499 and audit_rec['reason'] == 'cancelled_before_write'
            else:
                assert audit_rec['http_status'] == 503 and audit_rec['reason'] == 'read_timeout'
                assert audit_rec.get('mutation_phase') != 'folder_spawned'

        # --- 2. Item create hook (`item_spawned`) AFTER `folder_created=True`: cancel & deadline expiry ---
        for mode in ('cancel', 'expire'):
            st = json.loads(state.read_text())
            st['folders'] = []
            state.write_text(json.dumps(st))
            cancel_ev = threading.Event()

            def trip_in_item_hook_after_folder(*, kind, key, request_id, phase, _mode=mode, _ev=cancel_ev):
                real_record_res(kind=kind, key=key, request_id=request_id, phase=phase)
                if kind == 'item' and phase == 'item_spawned':
                    if _mode == 'cancel':
                        _ev.set()
                    else:
                        harness.clock.advance(200.0)

            adapter._record_spawn_reservation_locked = trip_in_item_hook_after_folder
            calls.write_text('')
            try:
                resp = harness.service.handle_create(
                    peer_ip='127.0.0.1',
                    auth_header='Bearer ' + writer,
                    content_type='application/json',
                    raw_body=json.dumps({'name': f'after-folder-hook-{mode}', 'type': 'login', 'password': 'pw'}).encode(),
                    cancel_event=cancel_ev,
                )
            finally:
                adapter._record_spawn_reservation_locked = real_record_res

            assert resp.status == 503
            logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
            assert sum(c == ['create', 'folder'] for c in logged) == 1
            assert sum(c == ['create', 'item'] for c in logged) == 0
            ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert [
                (r['kind'], r['phase'], r['status']) for r in ledger['reservations']
            ] == [('folder', 'folder_created', 'committed')]
            assert ledger['reservations'][0]['target_id'] == json.loads(state.read_text())['folders'][0]['id']
            req_entry = next(r for r in ledger['requests'] if r['request_id'] == resp.body['request_id'])
            audit_rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == resp.body['request_id']][-1]
            if mode == 'cancel':
                assert audit_rec['http_status'] == 499
                assert audit_rec['reason'] == 'cancelled_after_folder_create'
                assert audit_rec['mutation_phase'] == 'cancelled_after_folder_create'
                assert req_entry['phase'] == 'cancelled_after_folder_create' and req_entry['status'] == 'aborted'
            else:
                assert audit_rec['http_status'] == 503
                assert audit_rec['reason'] == 'read_timeout'
                assert audit_rec['mutation_phase'] == 'aborted_after_folder_create'
                assert req_entry['phase'] == 'aborted_after_folder_create' and req_entry['status'] == 'aborted'
            adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
            assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # --- 3. Item create hook (`item_spawned`) when folder ALREADY exists (`folder_created=False`): cancel & expiry ---
        st = json.loads(state.read_text())
        st['folders'] = [{'id': folder_id, 'name': 'agent-created'}]
        state.write_text(json.dumps(st))
        for mode in ('cancel', 'expire'):
            cancel_ev = threading.Event()

            def trip_in_item_hook(*, kind, key, request_id, phase, _mode=mode, _ev=cancel_ev):
                real_record_res(kind=kind, key=key, request_id=request_id, phase=phase)
                if kind == 'item' and phase == 'item_spawned':
                    if _mode == 'cancel':
                        _ev.set()
                    else:
                        harness.clock.advance(200.0)

            adapter._record_spawn_reservation_locked = trip_in_item_hook
            calls.write_text('')
            try:
                resp = harness.service.handle_create(
                    peer_ip='127.0.0.1',
                    auth_header='Bearer ' + writer,
                    content_type='application/json',
                    raw_body=json.dumps({'name': f'item-only-hook-{mode}', 'type': 'login', 'password': 'pw'}).encode(),
                    cancel_event=cancel_ev,
                )
            finally:
                adapter._record_spawn_reservation_locked = real_record_res

            assert resp.status == 503
            logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
            assert sum(c == ['create', 'item'] for c in logged) == 0
            ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert ledger['reservations'] == []
            audit_rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == resp.body['request_id']][-1]
            if mode == 'cancel':
                assert audit_rec['http_status'] == 499 and audit_rec['reason'] == 'cancelled_before_write'
            else:
                assert audit_rec['http_status'] == 503 and audit_rec['reason'] == 'read_timeout'
                assert audit_rec.get('mutation_phase') != 'item_spawned'

        # --- 4. Rename edit hook (`edit_spawned`): cancel & deadline expiry ---
        for mode in ('cancel', 'expire'):
            cancel_ev = threading.Event()

            def trip_in_edit_hook(*, kind, key, request_id, phase, status, _mode=mode, _ev=cancel_ev):
                real_record_phase(kind=kind, key=key, request_id=request_id, phase=phase, status=status)
                if kind == 'rename' and phase == 'edit_spawned':
                    if _mode == 'cancel':
                        _ev.set()
                    else:
                        harness.clock.advance(200.0)

            adapter._record_request_phase_locked = trip_in_edit_hook
            calls.write_text('')
            try:
                resp = harness.service.handle_rename(
                    peer_ip='127.0.0.1',
                    auth_header='Bearer ' + writer,
                    content_type='application/json',
                    raw_body=json.dumps({'name': 'hook-rename-src', 'new_name': f'hook-rename-dst-{mode}'}).encode(),
                    cancel_event=cancel_ev,
                )
            finally:
                adapter._record_request_phase_locked = real_record_phase

            assert resp.status == 503
            logged = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
            assert sum(c == ['edit', 'item'] for c in logged) == 0
            ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            req_entry = next(r for r in ledger['requests'] if r['request_id'] == resp.body['request_id'])
            audit_rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == resp.body['request_id']][-1]
            if mode == 'cancel':
                assert audit_rec['http_status'] == 499 and audit_rec['reason'] == 'cancelled_before_write'
                assert req_entry['phase'] == 'cancelled_before_write' and req_entry['status'] == 'aborted'
            else:
                assert audit_rec['http_status'] == 503 and audit_rec['reason'] == 'read_timeout'
                assert 'mutation_phase' not in audit_rec
                assert req_entry['phase'] == 'pre_spawn' and req_entry['status'] == 'aborted'

        # --- 5. Remaining deadline budget is recomputed after hook right before Popen ---
        observed_spawn_timeouts: list[float] = []
        real_spawn_bw = adapter._spawn_bw

        def observe_timeout(args, **kw):
            if args[:2] == ['create', 'item']:
                observed_spawn_timeouts.append(kw['timeout'])
            return real_spawn_bw(args, **kw)

        def consume_budget_in_item_hook(*, kind, key, request_id, phase):
            real_record_res(kind=kind, key=key, request_id=request_id, phase=phase)
            if kind == 'item' and phase == 'item_spawned':
                harness.clock.advance(3.5)

        adapter._spawn_bw = observe_timeout
        adapter._record_spawn_reservation_locked = consume_budget_in_item_hook
        try:
            adapter.create_item(
                {'name': 'budget-clamped-item', 'type': 1, 'login': {'password': 'pw'}},
                timeout_seconds=5.0,
                deadline=harness.clock.monotonic() + 5.0,
            )
        finally:
            adapter._spawn_bw = real_spawn_bw
            adapter._record_spawn_reservation_locked = real_record_res
        assert len(observed_spawn_timeouts) == 1
        assert observed_spawn_timeouts[0] == pytest.approx(1.5, abs=1e-6)
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round5_important2_ledger_serialized_byte_size_guard_and_reconciliation_headroom(
    harness,
):
    """Review pass 5 IMPORTANT 2:
    - Guard `pending_mutations.json` UTF-8 serialized byte size BEFORE atomic replacement.
    - New reservations fail closed (`VaultUnavailableError("pending_mutation_ledger_full")`) BEFORE
      spawning `bw` when crossing `MAX_LEDGER_RESERVATION_BYTES` (`MAX_LEDGER_BYTES - 64 KiB`),
      leaving the existing ledger completely intact, readable, and evicting ZERO unresolved entries.
    - Existing unresolved reservations still reconcile cleanly within the 64 KiB headroom.
    """
    from dataclasses import replace
    from garak.security import atomic_write_private_file, ensure_private_dir
    from garak.vault import (
        BitwardenCLIAdapter,
        MAX_LEDGER_BYTES,
        MAX_LEDGER_REQUEST_RECORDS,
        MAX_LEDGER_RESERVATION_BYTES,
    )

    root = harness.home_dir.parent
    script = root / 'bw-r5-i2'
    state = root / 'r5-i2-state.json'
    calls = root / 'r5-i2-calls.jsonl'
    folder_id = '88888888-9999-4aaa-8bbb-000000000801'
    state.write_text(json.dumps({
        'folders': [{'id': folder_id, 'name': 'agent-created'}],
        'items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r5-i2')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"88888888-9999-4aaa-8bbb-{{st['seq']:012x}}"
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['id'] = f"99999999-aaaa-4bbb-8ccc-{{st['seq']:012x}}"
    st['items'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        assert MAX_LEDGER_RESERVATION_BYTES == MAX_LEDGER_BYTES - 64 * 1024

        # Build a valid mode-0600 ledger with distinct unresolved item names right below MAX_LEDGER_RESERVATION_BYTES.
        scope = adapter._vault_scope()
        ts = adapter._ledger_utc_iso()
        reservations: list[dict[str, str]] = []
        idx = 0
        while True:
            candidate = {
                'vault_scope': scope,
                'kind': 'item',
                'key': f'pending-distinct-secret-{idx:05d}-' + ('x' * 80),
                'request_id': f'req_seed_{idx:05d}',
                'phase': 'item_spawned',
                'status': 'unresolved',
                'updated_at': ts,
            }
            trial_res = reservations + [candidate]
            trial_req = trial_res[-MAX_LEDGER_REQUEST_RECORDS:]
            trial_bytes = (
                json.dumps(
                    {'reservations': trial_res, 'requests': trial_req},
                    separators=(',', ':'),
                    ensure_ascii=False,
                ).encode('utf-8')
                + b'\n'
            )
            if len(trial_bytes) > MAX_LEDGER_RESERVATION_BYTES:
                break
            reservations.append(candidate)
            idx += 1

        seeded_requests = [dict(r) for r in reservations[-MAX_LEDGER_REQUEST_RECORDS:]]
        seeded_payload = (
            json.dumps(
                {'reservations': reservations, 'requests': seeded_requests},
                separators=(',', ':'),
                ensure_ascii=False,
            ).encode('utf-8')
            + b'\n'
        )
        assert MAX_LEDGER_RESERVATION_BYTES - 400 < len(seeded_payload) <= MAX_LEDGER_RESERVATION_BYTES
        ensure_private_dir(cfg.home_dir)
        ensure_private_dir(cfg.state_dir, root=cfg.home_dir)
        atomic_write_private_file(cfg.pending_mutations_path, seeded_payload, root=cfg.home_dir)
        initial_count = len(reservations)
        first_reserved_name = reservations[0]['key']
        last_reserved_name = reservations[-1]['key']

        # 1. Attempting a brand-new item create crosses MAX_LEDGER_RESERVATION_BYTES and fails closed BEFORE spawning bw!
        calls.write_text('')
        st_full, _, b_full = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': 'overflow-distinct-item-' + ('y' * 80),
                'type': 'login',
                'password': 'pw',
            }).encode(),
            headers=headers,
        )
        assert st_full == 503 and b_full['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        audit_full = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_full['request_id']][-1]
        assert audit_full['reason'] == 'pending_mutation_ledger_full'
        # Ledger on disk is untouched byte-for-byte (zero eviction, readable).
        assert cfg.pending_mutations_path.read_bytes() == seeded_payload

        # 2. Same fail-closed check before spawning `bw create folder` when folder is absent!
        st = json.loads(state.read_text())
        st['folders'] = []
        state.write_text(json.dumps(st))
        calls.write_text('')
        st_ffull, _, b_ffull = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': 'overflow-folder-trigger-' + ('z' * 80),
                'type': 'login',
                'password': 'pw',
            }).encode(),
            headers=headers,
        )
        assert st_ffull == 503 and b_ffull['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert cfg.pending_mutations_path.read_bytes() == seeded_payload

        # 3. Reveal an existing unresolved reservation (`last_reserved_name`) -> reconciles cleanly
        #    within the 64 KiB headroom without evicting any other unresolved entry!
        st = json.loads(state.read_text())
        st['folders'] = [{'id': folder_id, 'name': 'agent-created'}]
        st['items'] = [
            {
                'id': '99999999-aaaa-4bbb-8ccc-000000000001',
                'type': 1,
                'name': last_reserved_name,
                'login': {'password': 'pw'},
            }
        ]
        state.write_text(json.dumps(st))
        calls.write_text('')

        st_rec, _, b_rec = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': last_reserved_name, 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_rec == 409 and b_rec['error']['code'] == 'conflict'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        reconciled_doc = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(reconciled_doc['reservations']) == initial_count - 1
        remaining_keys = {r['key'] for r in reconciled_doc['reservations']}
        assert last_reserved_name not in remaining_keys
        assert first_reserved_name in remaining_keys
        last_req = next(r for r in reconciled_doc['requests'] if r['request_id'] == reservations[-1]['request_id'])
        assert last_req['phase'] == 'item_reconciled' and last_req['status'] == 'reconciled'

        # 4. Now that one reservation reconciled and freed space below MAX_LEDGER_RESERVATION_BYTES,
        #    a new short-named item fits and creates cleanly (201)!
        st_fit, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'fits-now', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_fit == 201
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round6_folder_created_ledger_resolution_failure_preserves_phase_and_reconciles(
    harness,
):
    """Review pass 6 IMPORTANT 1 (folder_created ledger resolution failure):
    - Advancing in-memory phase to `folder_created` BEFORE `_resolve_reservation_locked` preserves
      `mutation_phase == "folder_created"` and `reason == "pending_mutation_ledger_failed"` in the
      final audit when the post-create ledger save fails.
    - The durable unresolved `"folder"` reservation remains intact on disk, `bw create item` is not
      spawned, and once reconciled via `bw sync`, a retry reuses the single created folder (0 extra
      folder mutations) and succeeds with HTTP 201.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import AGENT_FOLDER_RESERVATION_KEY, BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r6-folder-ledger'
    state = root / 'r6-folder-ledger-state.json'
    calls = root / 'r6-folder-ledger-calls.jsonl'
    secret_pw = 'R6-FOLDER-LEDGER-NEVER-LEAK-901'
    state.write_text(json.dumps({
        'remote_folders': [],
        'pending_remote_folders': [],
        'reveal_pending_folders_on_sync': False,
        'remote_items': [],
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r6-folder')
elif a[0] == 'sync':
    if st.get('reveal_pending_folders_on_sync') and st.get('pending_remote_folders'):
        st['remote_folders'].extend(st['pending_remote_folders'])
        st['pending_remote_folders'] = []
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'folder'
    obj['id'] = f"aaaaaaaa-bbbb-4ccc-8ddd-{{st['seq']:012x}}"
    st['pending_remote_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"bbbbbbbb-cccc-4ddd-8eee-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}
        create_body = json.dumps({
            'name': 'folder-ledger-fail-secret',
            'type': 'login',
            'username': 'operator',
            'password': secret_pw,
        }).encode()

        real_save_ledger = adapter._save_mutation_ledger_locked

        def fail_only_on_folder_created(reservations, requests, *, for_new_reservation=False):
            if requests and requests[-1].get('phase') == 'folder_created':
                raise VaultUnavailableError('pending_mutation_ledger_failed')
            return real_save_ledger(
                reservations, requests, for_new_reservation=for_new_reservation
            )

        adapter._save_mutation_ledger_locked = fail_only_on_folder_created
        calls.write_text('')
        try:
            st_fail, _, b_fail = harness.http_request(
                'POST', '/v1/secrets/create', body=create_body, headers=headers
            )
        finally:
            adapter._save_mutation_ledger_locked = real_save_ledger

        assert st_fail == 503 and b_fail['error']['code'] == 'unavailable'
        logged_1 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged_1) == 1
        assert sum(c == ['create', 'item'] for c in logged_1) == 0
        assert adapter._sync_ok is False and adapter._index is None

        # 1. Final audit records confirmed `folder_created` phase and `pending_mutation_ledger_failed`.
        all_audits = harness.read_all_audit_records()
        assert secret_pw not in json.dumps(all_audits)
        fail_audit = [r for r in all_audits if r.get('request_id') == b_fail['request_id']][-1]
        assert fail_audit['http_status'] == 503
        assert fail_audit['outcome'] == 'error'
        assert fail_audit['reason'] == 'pending_mutation_ledger_failed'
        assert fail_audit['mutation_phase'] == 'folder_created'

        # 2. Durable unresolved folder reservation remains intact on disk.
        ledger_raw = cfg.pending_mutations_path.read_text('utf-8')
        assert secret_pw not in ledger_raw
        ledger_doc = json.loads(ledger_raw)
        assert len(ledger_doc['reservations']) == 1
        res_entry = ledger_doc['reservations'][0]
        assert res_entry['kind'] == 'folder'
        assert res_entry['key'] == AGENT_FOLDER_RESERVATION_KEY
        assert res_entry['phase'] == 'folder_spawned'
        assert res_entry['status'] == 'unresolved'
        assert res_entry['request_id'] == b_fail['request_id']
        req_entry = next(r for r in ledger_doc['requests'] if r['request_id'] == b_fail['request_id'])
        assert req_entry['phase'] == 'folder_spawned' and req_entry['status'] == 'unresolved'

        # While the folder is not yet visible on sync, retry fails closed with 0 extra mutations.
        calls.write_text('')
        st_unrec, _, b_unrec = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert st_unrec == 503 and b_unrec['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        unrec_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == b_unrec['request_id']
        ][-1]
        assert unrec_audit['reason'] == 'pending_mutation_unreconciled'

        # 3. Once sync reveals the created folder, safe retry reconciles the reservation,
        #    performs 0 extra folder creates, creates the item once, and succeeds with 201.
        st = json.loads(state.read_text())
        st['reveal_pending_folders_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        st_retry, _, _ = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert st_retry == 201
        retry_cmds = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in retry_cmds) == 0
        assert sum(c == ['create', 'item'] for c in retry_cmds) == 1

        final_db = json.loads(state.read_text())
        assert len(final_db['remote_folders']) == 1
        assert len(final_db['remote_items']) == 1

        reconciled_ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert [
            (r['kind'], r['key'], r['phase'], r['status'])
            for r in reconciled_ledger['reservations']
        ] == [('item', 'folder-ledger-fail-secret', 'item_created', 'committed')]
        assert reconciled_ledger['reservations'][0]['target_id'] == final_db['remote_items'][0]['id']
        orig_req = next(
            r for r in reconciled_ledger['requests'] if r['request_id'] == b_fail['request_id']
        )
        assert orig_req['phase'] == 'folder_reconciled' and orig_req['status'] == 'reconciled'

        st_fetch, _, b_fetch = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'folder-ledger-fail-secret'}).encode(),
            headers=headers,
        )
        assert st_fetch == 200 and b_fetch['value'] == secret_pw
        harness.clock.advance(301.0)
        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round6_item_created_ledger_resolution_failure_preserves_phase_and_reconciles(
    harness,
):
    """Review pass 6 IMPORTANT 1 (item_created ledger resolution failure):
    - Advancing in-memory phase to `item_created` BEFORE `_resolve_reservation_locked` and carrying
      `item_created` through `create_item`'s exception handler records `mutation_phase == "item_created"`
      and `reason == "pending_mutation_ledger_failed"` in the final audit when the post-create ledger
      save fails.
    - The durable unresolved `"item"` reservation remains intact on disk, no extra mutation occurs,
      and once reconciled via `bw sync`, retry performs 0 extra mutations (409 conflict while the
      committed item is present, 200 fetch of the secret, and 201 create once free).
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r6-item-ledger'
    state = root / 'r6-item-ledger-state.json'
    calls = root / 'r6-item-ledger-calls.jsonl'
    folder_uuid = 'cccccccc-dddd-4eee-8fff-000000000902'
    secret_note = 'R6-ITEM-LEDGER-NEVER-LEAK-902'
    state.write_text(json.dumps({
        'remote_folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'remote_items': [
            {'id': 'dddddddd-eeee-4fff-8000-000000000001', 'type': 1, 'name': 'seed-r6', 'login': {'password': 'seed-pw'}}
        ],
        'pending_remote_items': [],
        'reveal_pending_items_on_sync': False,
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r6-item')
elif a[0] == 'sync':
    if st.get('reveal_pending_items_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"eeeeeeee-ffff-4000-8111-{{st['seq']:012x}}"
    st['pending_remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # Warm sync freshness and name->UUID index first.
        st_warm, _, b_warm = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'seed-r6'}).encode(),
            headers=headers,
        )
        assert st_warm == 200 and b_warm['value'] == 'seed-pw'
        assert adapter._sync_ok is True and adapter._index is not None

        create_body = json.dumps({
            'name': '  Item-Ledger-Fail-Secret  ',
            'type': 'secure_note',
            'notes': f'NOTE_TOKEN={secret_note}',
        }).encode()

        real_save_ledger = adapter._save_mutation_ledger_locked

        def fail_only_on_item_created(reservations, requests, *, for_new_reservation=False):
            if requests and requests[-1].get('phase') == 'item_created':
                raise VaultUnavailableError('pending_mutation_ledger_failed')
            return real_save_ledger(
                reservations, requests, for_new_reservation=for_new_reservation
            )

        adapter._save_mutation_ledger_locked = fail_only_on_item_created
        calls.write_text('')
        try:
            st_fail, _, b_fail = harness.http_request(
                'POST', '/v1/secrets/create', body=create_body, headers=headers
            )
        finally:
            adapter._save_mutation_ledger_locked = real_save_ledger

        assert st_fail == 503 and b_fail['error']['code'] == 'unavailable'
        logged_1 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged_1) == 0
        assert sum(c == ['create', 'item'] for c in logged_1) == 1
        assert adapter._sync_ok is False and adapter._index is None

        # 1. Final audit records confirmed `item_created` phase and `pending_mutation_ledger_failed`.
        all_audits = harness.read_all_audit_records()
        assert secret_note not in json.dumps(all_audits)
        fail_audit = [r for r in all_audits if r.get('request_id') == b_fail['request_id']][-1]
        assert fail_audit['http_status'] == 503
        assert fail_audit['outcome'] == 'error'
        assert fail_audit['reason'] == 'pending_mutation_ledger_failed'
        assert fail_audit['mutation_phase'] == 'item_created'

        # 2. Durable unresolved item reservation remains intact on disk.
        ledger_raw = cfg.pending_mutations_path.read_text('utf-8')
        assert secret_note not in ledger_raw
        ledger_doc = json.loads(ledger_raw)
        assert len(ledger_doc['reservations']) == 1
        res_entry = ledger_doc['reservations'][0]
        assert res_entry['kind'] == 'item'
        assert res_entry['key'] == 'item-ledger-fail-secret'
        assert res_entry['phase'] == 'item_spawned'
        assert res_entry['status'] == 'unresolved'
        assert res_entry['request_id'] == b_fail['request_id']
        req_entry = next(r for r in ledger_doc['requests'] if r['request_id'] == b_fail['request_id'])
        assert req_entry['phase'] == 'item_spawned' and req_entry['status'] == 'unresolved'

        # While the created item is not yet visible on sync, retry fails closed with 0 extra mutations.
        calls.write_text('')
        st_unrec, _, b_unrec = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'ITEM-LEDGER-FAIL-SECRET', 'type': 'secure_note', 'notes': secret_note}).encode(),
            headers=headers,
        )
        assert st_unrec == 503 and b_unrec['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        unrec_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == b_unrec['request_id']
        ][-1]
        assert unrec_audit['reason'] == 'pending_mutation_unreconciled'

        # 3. Once sync reveals the committed item, safe retry reconciles the reservation with
        #    0 extra mutations (409 conflict for the committed name, 200 fetch of the secret,
        #    and 201 create once the name is clear).
        st = json.loads(state.read_text())
        st['reveal_pending_items_on_sync'] = True
        state.write_text(json.dumps(st))
        calls.write_text('')
        st_dup, _, b_dup = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'item-ledger-fail-secret', 'type': 'secure_note', 'notes': secret_note}).encode(),
            headers=headers,
        )
        assert st_dup == 409 and b_dup['error']['code'] == 'conflict'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert sum(
            it['name'].strip().casefold() == 'item-ledger-fail-secret'
            for it in json.loads(state.read_text())['remote_items']
        ) == 1

        reconciled_ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert reconciled_ledger['reservations'] == []
        orig_req = next(
            r for r in reconciled_ledger['requests'] if r['request_id'] == b_fail['request_id']
        )
        assert orig_req['phase'] == 'item_reconciled' and orig_req['status'] == 'reconciled'

        st_fetch, _, b_fetch = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({
                'name': '  Item-Ledger-Fail-Secret  ',
                'selector': {'kind': 'custom', 'name': 'NOTE_TOKEN'},
            }).encode(),
            headers=headers,
        )
        assert st_fetch == 200 and b_fetch['value'] == secret_note

        # If the item is subsequently removed upstream after reconciliation, a retry creates it cleanly (201).
        st = json.loads(state.read_text())
        st['remote_items'] = [
            it for it in st['remote_items']
            if it['name'].strip().casefold() != 'item-ledger-fail-secret'
        ]
        state.write_text(json.dumps(st))
        st_recreate, _, _ = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert st_recreate == 201
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round7_b1_post_replace_fsync_failure_retains_create_guards_across_restart(
    harness, monkeypatch
):
    """Review pass 6/7 B1 (post-replace directory fsync failure):
    - When `os.replace` succeeds on post-create ledger confirmation (`folder_created` or `item_created`)
      and directory `os.fsync` fails afterward (`AtomicWritePostReplaceError`), `pending_mutations.json`
      on disk STILL retains a durable create guard recording the confirmed UUID (`target_id`).
    - Across adapter restart + retry while the created UUID is not yet visible in `bw sync` + `bw list`,
      retry fails closed with HTTP 503 (`pending_mutation_unreconciled`) and 0 duplicate folders/items.
    - Once a fresh post-create `bw sync` + `bw list` observes the created UUID, the guard is pruned and
      retry produces 0 duplicate folders/items.
    """
    import errno
    import stat
    from dataclasses import replace
    from garak.vault import AGENT_FOLDER_RESERVATION_KEY, BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r7-b1-fsync'
    state = root / 'r7-b1-fsync-state.json'
    calls = root / 'r7-b1-fsync-calls.jsonl'
    secret_pw = 'R7-B1-FSYNC-SECRET-NEVER-LEAK-701'
    state.write_text(json.dumps({
        'remote_folders': [],
        'pending_remote_folders': [],
        'reveal_pending_folders_on_sync': False,
        'remote_items': [],
        'pending_remote_items': [],
        'reveal_pending_items_on_sync': False,
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r7-b1-fsync')
elif a[0] == 'sync':
    if st.get('reveal_pending_folders_on_sync') and st.get('pending_remote_folders'):
        st['remote_folders'].extend(st['pending_remote_folders'])
        st['pending_remote_folders'] = []
    if st.get('reveal_pending_items_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'folder'
    obj['id'] = f"aaaaaaaa-1111-4222-8333-{{st['seq']:012x}}"
    st['pending_remote_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"bbbbbbbb-2222-4333-8444-{{st['seq']:012x}}"
    st['pending_remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}
        create_body = json.dumps({
            'name': 'r7-b1-fsync-secret',
            'type': 'login',
            'username': 'operator',
            'password': secret_pw,
        }).encode()

        real_fsync = os.fsync
        state_dir_ino = os.stat(cfg.state_dir).st_ino
        fail_mode = {'target_phase': 'folder_created', 'tripped': False}

        def selective_dir_fsync(fd: int) -> None:
            st_fd = os.fstat(fd)
            if (
                stat.S_ISDIR(st_fd.st_mode)
                and st_fd.st_ino == state_dir_ino
                and fail_mode['target_phase'] is not None
                and cfg.pending_mutations_path.exists()
            ):
                doc = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
                if doc['requests'] and doc['requests'][-1].get('phase') == fail_mode['target_phase']:
                    fail_mode['tripped'] = True
                    raise OSError(errno.EIO, 'simulated post-replace dir fsync failure')
            return real_fsync(fd)

        # --- Part 1: Post-replace dir fsync fails on `folder_created` ---
        monkeypatch.setattr(os, 'fsync', selective_dir_fsync)
        calls.write_text('')
        st_f_fail, _, b_f_fail = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert fail_mode['tripped'] is True
        assert st_f_fail == 503 and b_f_fail['error']['code'] == 'unavailable'
        cmds_1 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in cmds_1) == 1
        assert sum(c == ['create', 'item'] for c in cmds_1) == 0

        created_folder_id = json.loads(state.read_text())['pending_remote_folders'][0]['id']
        ledger_1 = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger_1['reservations']) == 1
        assert ledger_1['reservations'][0]['kind'] == 'folder'
        assert ledger_1['reservations'][0]['key'] == AGENT_FOLDER_RESERVATION_KEY
        assert ledger_1['reservations'][0]['phase'] == 'folder_created'
        assert ledger_1['reservations'][0]['status'] == 'committed'
        assert ledger_1['reservations'][0]['target_id'] == created_folder_id

        # Restart adapter + retry while folder UUID is STILL unrevealed on sync -> 503, 0 duplicate folders!
        restarted_1 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_1
        calls.write_text('')
        st_f_retry_unrev, _, b_f_retry_unrev = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert st_f_retry_unrev == 503
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        unrev_f_audit = [
            r for r in harness.read_all_audit_records()
            if r.get('request_id') == b_f_retry_unrev['request_id']
        ][-1]
        assert unrev_f_audit['reason'] == 'pending_mutation_unreconciled'

        # Reveal created folder on sync, then inject post-replace dir fsync failure on `item_created`!
        st_db = json.loads(state.read_text())
        st_db['reveal_pending_folders_on_sync'] = True
        state.write_text(json.dumps(st_db))
        fail_mode['target_phase'] = 'item_created'
        fail_mode['tripped'] = False
        monkeypatch.setattr(os, 'fsync', selective_dir_fsync)
        calls.write_text('')
        st_i_fail, _, b_i_fail = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert fail_mode['tripped'] is True
        assert st_i_fail == 503 and b_i_fail['error']['code'] == 'unavailable'
        cmds_2 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in cmds_2) == 0  # reused single created folder!
        assert sum(c == ['create', 'item'] for c in cmds_2) == 1

        created_item_id = json.loads(state.read_text())['pending_remote_items'][0]['id']
        ledger_2 = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        # Folder guard was observed and pruned; item guard was written by os.replace before dir fsync failed!
        assert len(ledger_2['reservations']) == 1
        assert ledger_2['reservations'][0]['kind'] == 'item'
        assert ledger_2['reservations'][0]['key'] == 'r7-b1-fsync-secret'
        assert ledger_2['reservations'][0]['phase'] == 'item_created'
        assert ledger_2['reservations'][0]['status'] == 'committed'
        assert ledger_2['reservations'][0]['target_id'] == created_item_id

        # Restart adapter + retry while item UUID is STILL unrevealed on sync -> 503, 0 duplicate items!
        restarted_2 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_2
        calls.write_text('')
        for candidate_name in ('r7-b1-fsync-secret', '  R7-B1-FSYNC-SECRET  '):
            st_i_unrev, _, b_i_unrev = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': candidate_name, 'type': 'login', 'password': secret_pw}).encode(),
                headers=headers,
            )
            assert st_i_unrev == 503
            unrev_i_audit = [
                r for r in harness.read_all_audit_records()
                if r.get('request_id') == b_i_unrev['request_id']
            ][-1]
            assert unrev_i_audit['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        # Reveal created item UUID on sync + restart + retry -> prunes guard, returns 409 conflict, 0 duplicates!
        st_db = json.loads(state.read_text())
        st_db['reveal_pending_items_on_sync'] = True
        state.write_text(json.dumps(st_db))
        restarted_3 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_3
        calls.write_text('')
        st_dup, _, b_dup = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert st_dup == 409 and b_dup['error']['code'] == 'conflict'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        final_db = json.loads(state.read_text())
        assert len(final_db['remote_folders']) == 1 and final_db['pending_remote_folders'] == []
        assert len(final_db['remote_items']) == 1 and final_db['pending_remote_items'] == []
        st_fetch, _, b_fetch = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'r7-b1-fsync-secret'}).encode(),
            headers=headers,
        )
        assert st_fetch == 200 and b_fetch['value'] == secret_pw
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round7_b1_final_audit_failure_retains_create_guards_across_restart(
    harness, monkeypatch
):
    """Review pass 6/7 B1 (final audit failure after item save):
    - When `create_item` completes (`folder_created` + `item_created` saved durably) and final
      `audit.write` fails in `GarakService.handle_create` (HTTP 503 `audit_unavailable_after_commit`),
      the durable create guards for both the created folder UUID and created item UUID remain retained.
    - Across adapter restart + retry while delayed sync has not yet observed those UUIDs, retry fails
      closed with HTTP 503 (`pending_mutation_unreconciled`) and creates 0 duplicate folders/items.
    - Once sync/listing observes the created UUIDs, the guards are pruned and retry returns 409 with
      0 duplicate folders/items.
    """
    from dataclasses import replace
    from garak.errors import AuditUnavailableError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r7-b1-audit'
    state = root / 'r7-b1-audit-state.json'
    calls = root / 'r7-b1-audit-calls.jsonl'
    secret_pw = 'R7-B1-AUDIT-SECRET-NEVER-LEAK-702'
    state.write_text(json.dumps({
        'remote_folders': [],
        'pending_remote_folders': [],
        'reveal_pending_folders_on_sync': False,
        'remote_items': [],
        'pending_remote_items': [],
        'reveal_pending_items_on_sync': False,
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r7-b1-audit')
elif a[0] == 'sync':
    if st.get('reveal_pending_folders_on_sync') and st.get('pending_remote_folders'):
        st['remote_folders'].extend(st['pending_remote_folders'])
        st['pending_remote_folders'] = []
    if st.get('reveal_pending_items_on_sync') and st.get('pending_remote_items'):
        st['remote_items'].extend(st['pending_remote_items'])
        st['pending_remote_items'] = []
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'folder'
    obj['id'] = f"cccccccc-3333-4444-8555-{{st['seq']:012x}}"
    st['pending_remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"dddddddd-4444-4555-8666-{{st['seq']:012x}}"
    st['pending_remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}
        create_body = json.dumps({
            'name': 'r7-b1-audit-secret',
            'type': 'login',
            'password': secret_pw,
        }).encode()

        # Fail ONLY the final commit audit write (after write_started and after create_item succeeded).
        real_audit_write = harness.service.audit.write
        create_audit_calls = {'n': 0}

        def fail_final_commit_audit(record):
            if record.get('operation') == 'secret_create':
                create_audit_calls['n'] += 1
                if create_audit_calls['n'] == 2:
                    raise AuditUnavailableError('disk_error_after_item_save')
            return real_audit_write(record)

        monkeypatch.setattr(harness.service.audit, 'write', fail_final_commit_audit)
        calls.write_text('')
        st_503, _, b_503 = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        monkeypatch.setattr(harness.service.audit, 'write', real_audit_write)
        harness.service.audit.probe_and_recover()

        assert st_503 == 503 and b_503['error']['code'] == 'unavailable'
        first_cmds = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in first_cmds) == 1
        assert sum(c == ['create', 'item'] for c in first_cmds) == 1

        # Immediate fetch after create runs a fresh post-create sync (cannot reuse
        # pre-mutation sync), reflects remote state (404 while unrevealed), and MUST NOT
        # prune either durable guard before the created UUIDs appear upstream!
        assert adapter._synced_since_last_mutation is False
        st_warm_fetch, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'r7-b1-audit-secret'}).encode(),
            headers=headers,
        )
        assert st_warm_fetch == 404
        ledger_before_restart = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger_before_restart['reservations']) == 2

        # Adapter restart + retry while delayed sync still hasn't revealed folder or item upstream:
        # BOTH same-name retry AND different-name create (which would duplicate the folder!) fail closed with 0 creates!
        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        calls.write_text('')
        for retry_name in ('r7-b1-audit-secret', 'r7-b1-other-secret'):
            code_r, _, body_r = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': retry_name, 'type': 'login', 'password': secret_pw}).encode(),
                headers=headers,
            )
            assert code_r == 503
            rec_r = [
                r for r in harness.read_all_audit_records()
                if r.get('request_id') == body_r['request_id']
            ][-1]
            assert rec_r['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        # Reveal folder first (item still delayed): item guard STILL blocks duplicate `r7-b1-audit-secret`,
        # while a post-create synced folder listing (`list_items`) observes the folder UUID and prunes the folder guard!
        st_db = json.loads(state.read_text())
        st_db['reveal_pending_folders_on_sync'] = True
        state.write_text(json.dumps(st_db))
        calls.write_text('')
        code_item_still_blocked, _, _ = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert code_item_still_blocked == 503
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        harness.clock.advance(301.0)
        restarted.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        remaining_after_folder = json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
        assert len(remaining_after_folder) == 1 and remaining_after_folder[0]['kind'] == 'item'

        # Reveal item on sync + retry: prunes item guard to [], returns 409 conflict, 0 duplicate folders or items!
        st_db = json.loads(state.read_text())
        st_db['reveal_pending_items_on_sync'] = True
        state.write_text(json.dumps(st_db))
        calls.write_text('')
        code_conflict, _, body_conflict = harness.http_request(
            'POST', '/v1/secrets/create', body=create_body, headers=headers
        )
        assert code_conflict == 409 and body_conflict['error']['code'] == 'conflict'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        final_db = json.loads(state.read_text())
        assert len(final_db['remote_folders']) == 1 and final_db['pending_remote_folders'] == []
        assert len(final_db['remote_items']) == 1 and final_db['pending_remote_items'] == []
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round7_b2_uncertain_rename_reserves_destination_against_create_and_rename_across_restart(
    harness,
):
    """Review pass 6/7 B2 (reserve normalized destination on uncertain rename):
    - Before spawning `bw edit item <id>`, reserve the normalized destination name (`kind="rename"`,
      `key=normalized_dest`, `target_id=pinned_uuid`).
    - On delayed edit + CLI error + adapter restart, while the pinned item has not yet reconciled on
      `bw sync` (still appearing under its old name), NEITHER `create` NOR `rename` can take the
      normalized destination name (and the unreconciled pinned item cannot be edited again), failing
      closed with HTTP 503 (`pending_mutation_unreconciled`) and 0 `bw create` / `bw edit` calls.
    - Once `bw sync` reveals the pinned item at the destination name, the reservation reconciles and
      prunes cleanly, `create` / `rename` return HTTP 409 (`conflict` / `target_name_exists`) with 0
      duplicate IDs, and `fetch` retrieves the single renamed item.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r7-b2'
    state = root / 'r7-b2-state.json'
    calls = root / 'r7-b2-calls.jsonl'
    id_src = '11111111-aaaa-4bbb-8ccc-000000000721'
    id_other = '22222222-bbbb-4ccc-8ddd-000000000722'
    id_folder = '33333333-cccc-4ddd-8eee-000000000723'
    secret_src = 'R7-B2-RENAMED-SECRET-721'
    state.write_text(json.dumps({
        'remote_folders': [{'id': id_folder, 'name': 'agent-created'}],
        'remote_items': [
            {'id': id_src, 'type': 1, 'name': 'alpha-src', 'login': {'username': 'u1', 'password': secret_src}},
            {'id': id_other, 'type': 1, 'name': 'beta-other', 'login': {'username': 'u2', 'password': 'pw-other'}},
        ],
        'pending_remote_edits': [],
        'reveal_pending_edits_on_sync': False,
        'local_folders': [],
        'local_items': [],
        'delayed_edit_error': True,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r7-b2')
elif a[0] == 'sync':
    if st.get('reveal_pending_edits_on_sync') and st.get('pending_remote_edits'):
        for edited_obj in st['pending_remote_edits']:
            st['remote_items'] = [
                copy.deepcopy(edited_obj) if it['id'] == edited_obj['id'] else it
                for it in st['remote_items']
            ]
        st['pending_remote_edits'] = []
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"44444444-dddd-4eee-8fff-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    st['local_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    if st.get('delayed_edit_error'):
        st['delayed_edit_error'] = False
        st['pending_remote_edits'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway; upstream edit outcome uncertain\\n')
        sys.exit(1)
    st['remote_items'] = [copy.deepcopy(obj) if it['id'] == a[2] else it for it in st['remote_items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # 1. Uncertain rename: delayed edit queued upstream + CLI non-zero exit.
        calls.write_text('')
        st_ren, _, b_ren = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'alpha-src', 'new_name': '  Omega-Dest  '}).encode(),
            headers=headers,
        )
        assert st_ren == 503 and b_ren['error']['code'] == 'unavailable'
        assert sum(json.loads(x)[:2] == ['edit', 'item'] for x in calls.read_text().splitlines()) == 1

        ledger_doc = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger_doc['reservations']) == 1
        res = ledger_doc['reservations'][0]
        assert res['kind'] == 'rename'
        assert res['key'] == 'omega-dest'
        assert res['target_id'] == id_src
        assert res['phase'] == 'edit_spawned'
        assert res['status'] == 'unresolved'

        # 2. Adapter restart while delayed edit is STILL unrevealed (`alpha-src` still has old name on sync).
        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        calls.write_text('')

        # 2a. `create` CANNOT take `omega-dest` (any case/whitespace variant)!
        for create_candidate in ('omega-dest', 'OMEGA-DEST', '  Omega-Dest  '):
            code_c, _, body_c = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': create_candidate, 'type': 'login', 'password': 'pw-dup'}).encode(),
                headers=headers,
            )
            assert code_c == 503 and body_c['error']['code'] == 'unavailable'
            rec_c = [
                r for r in harness.read_all_audit_records()
                if r.get('request_id') == body_c['request_id']
            ][-1]
            assert rec_c['reason'] == 'pending_mutation_unreconciled'

        # 2b. `rename` (other item by name, other item by explicit ID, retry of same rename, or re-editing pinned ID) CANNOT proceed!
        for ren_payload in (
            {'name': 'beta-other', 'new_name': 'omega-dest'},
            {'name': 'beta-other', 'new_name': 'OMEGA-DEST', 'item_id': id_other},
            {'name': 'alpha-src', 'new_name': '  Omega-Dest  '},
            {'name': 'alpha-src', 'new_name': 'different-dest'},
        ):
            code_r, _, body_r = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps(ren_payload).encode(),
                headers=headers,
            )
            assert code_r == 503 and body_r['error']['code'] == 'unavailable'
            rec_r = [
                r for r in harness.read_all_audit_records()
                if r.get('request_id') == body_r['request_id']
            ][-1]
            assert rec_r['reason'] == 'pending_mutation_unreconciled'

        logged_while_pending = [json.loads(x)[0] for x in calls.read_text().splitlines()]
        assert 'create' not in logged_while_pending
        assert 'edit' not in logged_while_pending

        # 3. Reveal delayed edit on sync -> reconciles pinned item, prunes reservation, blocks duplicate with 409!
        st_db = json.loads(state.read_text())
        st_db['reveal_pending_edits_on_sync'] = True
        state.write_text(json.dumps(st_db))
        calls.write_text('')

        code_c409, _, body_c409 = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'omega-dest', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert code_c409 == 409 and body_c409['error']['code'] == 'conflict'

        code_r409, _, body_r409 = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'beta-other', 'new_name': 'OMEGA-DEST'}).encode(),
            headers=headers,
        )
        assert code_r409 == 409 and body_r409['error']['code'] == 'target_name_exists'
        assert not any(json.loads(x)[0] in ('create', 'edit') for x in calls.read_text().splitlines())

        reconciled_doc = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert reconciled_doc['reservations'] == []
        ren_req = next(r for r in reconciled_doc['requests'] if r['request_id'] == b_ren['request_id'])
        assert ren_req['phase'] == 'edit_reconciled' and ren_req['status'] == 'reconciled'

        final_items = json.loads(state.read_text())['remote_items']
        assert len(final_items) == 2
        omega_holders = [it for it in final_items if it['name'].strip().casefold() == 'omega-dest']
        assert len(omega_holders) == 1 and omega_holders[0]['id'] == id_src

        code_fetch, _, body_fetch = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': '  Omega-Dest  '}).encode(),
            headers=headers,
        )
        assert code_fetch == 200 and body_fetch['value'] == secret_src
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round7_b3_rename_rejects_non_uuid_selected_and_fetched_ids_with_zero_leakage(
    harness,
):
    """Review pass 6/7 B3 (strict UUID validation in rename):
    - Rejects malformed non-UUID `id` values in `bw list items` (lone match or ambiguous candidate set)
      BEFORE persisting to `pending_mutations.json`, passing to `bw get`/`bw edit` argv, or returning
      in HTTP 200 / 409 responses.
    - Verifies the `id` inside the fetched `bw get item <uuid>` JSON matches the pinned UUID before editing.
    - Enforces defense-in-depth UUID checks on direct adapter `item_id` calls, `FakeVaultAdapter`, and
      `GarakService.handle_rename` responses, with zero leakage of synthetic non-UUID secret strings.
    """
    from dataclasses import replace
    from garak.errors import AmbiguousMatchError, VaultMalformedResponseError
    from garak.vault import BitwardenCLIAdapter
    from tests.conftest import LeakScanner

    root = harness.home_dir.parent
    script = root / 'bw-r7-b3'
    state = root / 'r7-b3-state.json'
    calls = root / 'r7-b3-calls.jsonl'
    secret_in_id = 'SYNTHETIC-NON-UUID-SECRET-ID-NEVER-LEAK-77419'
    valid_uuid_1 = '55555555-aaaa-4bbb-8ccc-000000000731'
    valid_uuid_2 = '66666666-bbbb-4ccc-8ddd-000000000732'
    state.write_text(json.dumps({
        'items': [],
        'get_override': None,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r7-b3')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['items']))
elif a[0] == 'get':
    if st.get('get_override') is not None:
        print(json.dumps(st['get_override']))
        sys.exit(0)
    matches = [x for x in st['items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'edit':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # 1. Lone matching item with non-UUID secret string in `id`: rejected before `get`/`edit`/ledger!
        state.write_text(json.dumps({
            'items': [
                {'id': secret_in_id, 'type': 1, 'name': 'malformed-item', 'login': {'username': 'alice', 'password': 'pw'}}
            ],
            'get_override': None,
        }))
        calls.write_text('')
        st_1, _, b_1 = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'malformed-item', 'new_name': 'clean-dest'}).encode(),
            headers=headers,
        )
        assert st_1 == 503
        assert b_1 == {'error': {'code': 'unavailable'}, 'request_id': b_1['request_id']}
        assert secret_in_id not in calls.read_text()
        assert not any(json.loads(x)[0] in ('get', 'edit') for x in calls.read_text().splitlines())

        # 2. Ambiguous matching set containing a non-UUID `id` (with and without `match_username`):
        #    MUST fail closed (503) without echoing `secret_in_id` into 409 `candidates` or `get`/`edit`!
        state.write_text(json.dumps({
            'items': [
                {'id': valid_uuid_1, 'type': 1, 'name': 'ambig-malformed', 'login': {'username': 'alice', 'password': 'pw1'}},
                {'id': secret_in_id, 'type': 1, 'name': 'ambig-malformed', 'login': {'username': 'bob', 'password': 'pw2'}},
            ],
            'get_override': None,
        }))
        calls.write_text('')
        for payload in (
            {'name': 'ambig-malformed', 'new_name': 'clean-dest'},
            {'name': 'ambig-malformed', 'new_name': 'clean-dest', 'match_username': 'alice'},
            {'name': 'ambig-malformed', 'new_name': 'clean-dest', 'match_username': 'bob'},
        ):
            code_a, _, body_a = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps(payload).encode(),
                headers=headers,
            )
            assert code_a == 503
            assert secret_in_id not in json.dumps(body_a)
        assert secret_in_id not in calls.read_text()
        assert not any(json.loads(x)[0] in ('get', 'edit') for x in calls.read_text().splitlines())

        # 3. Valid UUID in `bw list items`, but `bw get item <uuid>` returns non-UUID, missing, or mismatched UUID!
        for bad_get_obj in (
            {'id': secret_in_id, 'type': 1, 'name': 'pinned-item', 'login': {'password': 'pw'}},
            {'type': 1, 'name': 'pinned-item', 'login': {'password': 'pw'}},
            {'id': valid_uuid_2, 'type': 1, 'name': 'pinned-item', 'login': {'password': 'pw'}},
        ):
            state.write_text(json.dumps({
                'items': [
                    {'id': valid_uuid_1, 'type': 1, 'name': 'pinned-item', 'login': {'password': 'pw'}}
                ],
                'get_override': bad_get_obj,
            }))
            calls.write_text('')
            code_g, _, body_g = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps({'name': 'pinned-item', 'new_name': 'clean-dest'}).encode(),
                headers=headers,
            )
            assert code_g == 503
            assert secret_in_id not in json.dumps(body_g)
            argv_g = calls.read_text()
            assert secret_in_id not in argv_g
            assert not any(json.loads(x)[0] == 'edit' for x in argv_g.splitlines())

        # 4. Direct Python adapter / FakeVaultAdapter / service response guards:
        with pytest.raises(VaultMalformedResponseError):
            adapter.rename_item(
                name='pinned-item',
                new_name='clean-dest',
                item_id=secret_in_id,
                timeout_seconds=10.0,
            )

        harness.vault.set_items([
            {'id': secret_in_id, 'type': 1, 'name': 'fake-malformed', 'login': {'password': 'pw'}}
        ])
        with pytest.raises(VaultMalformedResponseError):
            harness.vault.rename_item(
                name='fake-malformed',
                new_name='clean-dest',
                timeout_seconds=10.0,
            )

        class _BadReturnVault:
            _accepts_request_id = True

            def __init__(self, mode: str) -> None:
                self._mode = mode

            def rename_item(self, **_kw):
                if self._mode == 'return_non_uuid':
                    return {'item_id': secret_in_id, 'old_name': 'x', 'new_name': 'y'}
                raise AmbiguousMatchError(
                    'ambiguous_item',
                    candidates=[{'item_id': secret_in_id, 'username': None, 'item_type': 'login'}],
                )

        for bad_mode in ('return_non_uuid', 'ambiguous_non_uuid'):
            harness.service.vault = _BadReturnVault(bad_mode)
            code_s, _, body_s = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps({'name': 'x', 'new_name': 'y'}).encode(),
                headers=headers,
            )
            assert code_s == 503
            assert secret_in_id not in json.dumps(body_s)

        if cfg.pending_mutations_path.exists():
            assert secret_in_id not in cfg.pending_mutations_path.read_text('utf-8')
        assert secret_in_id not in json.dumps(harness.read_all_audit_records())
        assert secret_in_id not in json.dumps(harness.alerts.list_alerts())
        scanner = LeakScanner(sentinels=[secret_in_id])
        scanner.scan_tree(cfg.home_dir)
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round7_i1_post_replace_fsync_error_on_initial_reservation_cleans_up_without_wedge(
    harness, monkeypatch
):
    """Review pass 6/7 I1 (`AtomicWritePostReplaceError` on never-launched initial reservation save):
    - When `os.replace` succeeds on initial reservation save (`folder_spawned`, `item_spawned`, or
      rename `edit_spawned`) and directory `os.fsync` fails afterward (`AtomicWritePostReplaceError`),
      no `bw` mutation child process is spawned and the matching never-launched reservation is cleaned
      up under lock before returning HTTP 503 (`pending_mutation_ledger_failed`).
    - Across adapter restart, subsequent writes are NOT wedged with `503 pending_mutation_unreconciled`
      and succeed cleanly with 0 extra spawns.
    - If storage also fails during immediate cleanup (file `fsync` failing too), the queued cleanup
      flushes automatically on the next in-process operation once storage recovers.
    """
    import errno
    import stat
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r7-i1'
    state = root / 'r7-i1-state.json'
    calls = root / 'r7-i1-calls.jsonl'
    rename_uuid = '77777777-cccc-4ddd-8eee-000000000741'
    state.write_text(json.dumps({
        'folders': [],
        'items': [
            {'id': rename_uuid, 'type': 1, 'name': 'i1-rename-src', 'login': {'password': 'pw-i1'}}
        ],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r7-i1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'folder'
    obj['id'] = f"88888888-dddd-4eee-8fff-{{st['seq']:012x}}"
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"99999999-eeee-4fff-8000-{{st['seq']:012x}}"
    st['items'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    st['items'] = [obj if it['id'] == a[2] else it for it in st['items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        real_fsync = os.fsync
        state_dir_ino = os.stat(cfg.state_dir).st_ino

        def make_failing_dir_fsync(*, fail_all_fsync_after_trip: bool = False):
            tracker = {'dir_failures': 0}

            def _fsync(fd: int) -> None:
                if fail_all_fsync_after_trip and tracker['dir_failures'] > 0:
                    raise OSError(errno.EIO, 'simulated total fsync outage during cleanup')
                st_fd = os.fstat(fd)
                if stat.S_ISDIR(st_fd.st_mode) and st_fd.st_ino == state_dir_ino:
                    tracker['dir_failures'] += 1
                    raise OSError(errno.EIO, 'simulated state_dir fsync failure')
                return real_fsync(fd)

            return _fsync, tracker

        # --- 1. Initial `folder_spawned` reservation save fails dir fsync + adapter restart ---
        fsync_fn, tracker = make_failing_dir_fsync()
        monkeypatch.setattr(os, 'fsync', fsync_fn)
        calls.write_text('')
        st_f1, _, b_f1 = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-first-secret', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert tracker['dir_failures'] >= 1
        assert st_f1 == 503 and b_f1['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        aud_f1 = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_f1['request_id']][-1]
        assert aud_f1['reason'] == 'pending_mutation_ledger_failed'
        assert 'mutation_phase' not in aud_f1
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # Restart adapter + retry -> NOT wedged, creates folder once and item once (201)!
        adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter
        calls.write_text('')
        st_f2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-first-secret', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_f2 == 201
        cmds_f2 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in cmds_f2) == 1
        assert sum(c == ['create', 'item'] for c in cmds_f2) == 1

        # Observe first created folder + item so ledger reservations start clean for Part 2.
        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # --- 2. Initial `item_spawned` reservation save fails dir fsync + adapter restart ---
        fsync_fn_2, tracker_2 = make_failing_dir_fsync()
        monkeypatch.setattr(os, 'fsync', fsync_fn_2)
        calls.write_text('')
        st_i1, _, b_i1 = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-second-secret', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert tracker_2['dir_failures'] >= 1
        assert st_i1 == 503
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter
        calls.write_text('')
        st_i2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-second-secret', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_i2 == 201
        cmds_i2 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'item'] for c in cmds_i2) == 1

        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)

        # --- 3. Initial rename `edit_spawned` reservation save fails dir fsync + adapter restart ---
        fsync_fn_3, tracker_3 = make_failing_dir_fsync()
        monkeypatch.setattr(os, 'fsync', fsync_fn_3)
        calls.write_text('')
        st_r1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'i1-rename-src', 'new_name': 'i1-rename-dst'}).encode(),
            headers=headers,
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert tracker_3['dir_failures'] >= 1
        assert st_r1 == 503
        assert not any(json.loads(x)[0] == 'edit' for x in calls.read_text().splitlines())
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter
        calls.write_text('')
        st_r2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'i1-rename-src', 'new_name': 'i1-rename-dst'}).encode(),
            headers=headers,
        )
        assert st_r2 == 200
        assert sum(json.loads(x)[:2] == ['edit', 'item'] for x in calls.read_text().splitlines()) == 1

        # --- 4. Total fsync outage during immediate cleanup recovers on next operation when storage permits ---
        adapter.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0)
        fsync_fn_4, tracker_4 = make_failing_dir_fsync(fail_all_fsync_after_trip=True)
        monkeypatch.setattr(os, 'fsync', fsync_fn_4)
        calls.write_text('')
        st_t1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-deferred-cleanup', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        monkeypatch.setattr(os, 'fsync', real_fsync)

        assert tracker_4['dir_failures'] == 1
        assert st_t1 == 503
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        # Immediate cleanup could not replace on disk due to file fsync failure, so entry is queued for recovery.
        assert len(json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']) == 1

        calls.write_text('')
        st_t2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'i1-deferred-cleanup', 'type': 'login', 'password': 'pw'}).encode(),
            headers=headers,
        )
        assert st_t2 == 201
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round8_b1_malformed_listings_never_release_create_reservations(harness):
    """Review pass 8 BLOCKER 1:
    - Malformed `deletedDate` values (e.g. `"false"`, `False`, `0`, `""`, `"not-a-date"`,
      `"2026-02-30"`) NEVER count as trashed and NEVER retire `committed` or `unresolved`
      reservations, while still blocking duplicate name collisions.
    - Name-only / ID-less / non-UUID rows NEVER clear an `unresolved` reservation (e.g. after
      failed confirmation before replacement across restart), while still blocking duplicates;
      a subsequent empty listing across restart still blocks with `pending_mutation_unreconciled`.
    - Ambiguous multi-document JSON listings (and duplicate-key listings) are rejected strictly
      BEFORE mutating the reservation ledger.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r8-b1'
    state = root / 'r8-b1-state.json'
    calls = root / 'r8-b1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000000801'
    state.write_text(json.dumps({
        'folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'list_raw': '[]',
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r8-b1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'folders':
    print(json.dumps(st['folders']))
elif a[0] == 'list' and a[1] == 'items':
    sys.stdout.write(st['list_raw'])
    sys.stdout.flush()
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"bbbb2222-2222-4222-8222-{{st['seq']:012x}}"
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        def _set_list_raw(raw_text: str) -> None:
            st_db = json.loads(state.read_text())
            st_db['list_raw'] = raw_text
            state.write_text(json.dumps(st_db))

        # --- Part 1: Committed reservation + `"deletedDate":"false"` (and other malformed values) ---
        calls.write_text('')
        st_c1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r8-committed-item', 'type': 'login', 'password': 'pw-1'}).encode(),
            headers=headers,
        )
        assert st_c1 == 201
        ledger_after_c1 = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger_after_c1['reservations']) == 1
        created_uuid = ledger_after_c1['reservations'][0]['target_id']
        assert ledger_after_c1['reservations'][0]['status'] == 'committed'

        # Restart adapter and return UUID + name with malformed deletedDate values:
        # must block duplicate create (409), spawn ZERO creates, and NEVER retire the committed guard!
        for bad_deleted_date in ('false', False, True, 0, '', 'not-a-date', '2026-02-30'):
            restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
            harness.service.vault = restarted
            _set_list_raw(json.dumps([
                {'id': created_uuid, 'type': 1, 'name': 'r8-committed-item', 'deletedDate': bad_deleted_date}
            ]) + '\n')
            calls.write_text('')
            st_dup, _, b_dup = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': 'r8-committed-item', 'type': 'login', 'password': 'pw-dup'}).encode(),
                headers=headers,
            )
            assert st_dup == 409 and b_dup['error']['code'] == 'conflict'
            assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
            ledger_now = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert len(ledger_now['reservations']) == 1
            assert ledger_now['reservations'][0]['target_id'] == created_uuid

        # Also malformed deletedDate WITHOUT name: must NOT retire committed guard -> 503 pending_mutation_unreconciled!
        restarted_noname = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_noname
        _set_list_raw(json.dumps([{'id': created_uuid, 'type': 1, 'deletedDate': 'false'}]) + '\n')
        calls.write_text('')
        st_nn, _, b_nn = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r8-committed-item', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_nn == 503 and b_nn['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
        assert len(json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']) == 1

        # Restart with empty listing -> committed guard is STILL intact, blocking duplicate create!
        restarted_empty = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_empty
        _set_list_raw('[]\n')
        calls.write_text('')
        st_emp, _, b_emp = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r8-committed-item', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_emp == 503 and b_emp['error']['code'] == 'unavailable'
        rec_emp = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_emp['request_id']][-1]
        assert rec_emp['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        # --- Part 2: Ambiguous multi-document and duplicate-key listings never mutate ledger ---
        trashed_row = json.dumps([
            {'id': created_uuid, 'type': 1, 'name': 'r8-committed-item', 'deletedDate': '2026-01-01T00:00:00.000Z'}
        ])
        live_row = json.dumps([
            {'id': created_uuid, 'type': 1, 'name': 'r8-committed-item', 'deletedDate': None}
        ])
        dup_key_row = (
            f'[{{"id":"{created_uuid}","type":1,"name":"r8-committed-item",'
            f'"deletedDate":null,"deletedDate":"2026-01-01T00:00:00.000Z"}}]\n'
        )
        for bad_listing in (
            f'{trashed_row}\n{live_row}\n',
            f'{trashed_row}{live_row}\n',
            f'[]\n{live_row}\n',
            f'{trashed_row}\n{{"extra":true}}\n',
            dup_key_row,
        ):
            restarted_md = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
            harness.service.vault = restarted_md
            _set_list_raw(bad_listing)
            calls.write_text('')
            st_md, _, _ = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': 'r8-committed-item', 'type': 'login', 'password': 'pw-dup'}).encode(),
                headers=headers,
            )
            assert st_md == 503
            assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
            assert len(json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']) == 1

        # Valid ISO-8601 trashed row with canonical UUID finally retires the committed reservation.
        restarted_clean = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_clean
        _set_list_raw(trashed_row + '\n')
        restarted_clean.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=20.0)
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # --- Part 3: Unresolved reservation after failed confirmation before replacement + name-only row across restart ---
        adapter_unres = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter_unres
        _set_list_raw('[]\n')

        def _fail_confirm_before_replace(**_kw):
            raise VaultUnavailableError('pending_mutation_ledger_failed')

        adapter_unres._confirm_reservation_locked = _fail_confirm_before_replace
        calls.write_text('')
        st_fail_conf, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r8-unresolved-item', 'type': 'login', 'password': 'pw-u'}).encode(),
            headers=headers,
        )
        assert st_fail_conf == 503
        assert sum(json.loads(x)[:2] == ['create', 'item'] for x in calls.read_text().splitlines()) == 1
        unres_ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(unres_ledger['reservations']) == 1
        assert unres_ledger['reservations'][0]['status'] == 'unresolved'
        assert 'target_id' not in unres_ledger['reservations'][0]

        # Restart and return a name-only row (and also empty-ID / non-UUID rows):
        # retry reports 409 conflict (blocks duplicate) AND MUST NOT clear the unresolved reservation!
        for malformed_row in (
            {'name': 'r8-unresolved-item'},
            {'id': '', 'name': 'r8-unresolved-item'},
            {'id': 'not-a-uuid', 'name': 'r8-unresolved-item'},
            {'id': 'cccc3333-3333-4333-8333-000000000803', 'name': 'r8-unresolved-item', 'deletedDate': 'false'},
        ):
            restarted_name_only = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
            harness.service.vault = restarted_name_only
            _set_list_raw(json.dumps([malformed_row]) + '\n')
            calls.write_text('')
            st_no, _, b_no = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': 'r8-unresolved-item', 'type': 'login', 'password': 'pw-u2'}).encode(),
                headers=headers,
            )
            assert st_no == 409 and b_no['error']['code'] == 'conflict'
            assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
            ledger_still = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert len(ledger_still['reservations']) == 1
            assert ledger_still['reservations'][0]['status'] == 'unresolved'

        # Restart AGAIN with an empty listing -> unresolved guard is STILL present, blocking second create!
        restarted_empty_2 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_empty_2
        _set_list_raw('[]\n')
        calls.write_text('')
        st_emp2, _, b_emp2 = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r8-unresolved-item', 'type': 'login', 'password': 'pw-u3'}).encode(),
            headers=headers,
        )
        assert st_emp2 == 503 and b_emp2['error']['code'] == 'unavailable'
        rec_emp2 = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_emp2['request_id']][-1]
        assert rec_emp2['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round8_b2_rename_strict_utf8_and_unique_key_single_object_json(harness):
    """Review pass 8 BLOCKER 2:
    - On the rename full-item write path (`bw get item` before `bw edit item`), invalid UTF-8
      bytes (e.g. `0xff` inside the fetched password), duplicate JSON keys (top-level or nested),
      leading warnings, trailing garbage, or multi-object streams MUST raise
      `VaultMalformedResponseError` immediately and spawn ZERO `bw edit` calls.
    """
    from dataclasses import replace
    from garak.errors import VaultMalformedResponseError
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r8-b2'
    raw_get_path = root / 'r8-b2-get.bin'
    calls = root / 'r8-b2-calls.jsonl'
    item_uuid = 'dddd4444-4444-4444-8444-000000000804'
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r8-b2')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps([{{'id': {item_uuid!r}, 'type': 1, 'name': 'b2-target', 'login': {{'username': 'alice', 'password': 'pw'}}}}]))
elif a[0] == 'get' and a[1] == 'item':
    sys.stdout.buffer.write(open({str(raw_get_path)!r}, 'rb').read())
    sys.stdout.buffer.flush()
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        valid_prefix = (
            f'{{"id":"{item_uuid}","type":1,"name":"b2-target",'
            f'"login":{{"username":"alice","password":"pw-'
        ).encode('utf-8')
        invalid_utf8_payload = valid_prefix + b'\xff-secret"}}\n'

        dup_top_key_payload = (
            f'{{"id":"{item_uuid}","type":1,"name":"b2-target","name":"b2-target",'
            f'"login":{{"username":"alice","password":"pw"}}}}\n'
        ).encode('utf-8')
        dup_nested_key_payload = (
            f'{{"id":"{item_uuid}","type":1,"name":"b2-target",'
            f'"login":{{"username":"alice","password":"pw-real","password":"pw-shadow"}}}}\n'
        ).encode('utf-8')
        valid_obj = json.dumps({
            'id': item_uuid,
            'type': 1,
            'name': 'b2-target',
            'login': {'username': 'alice', 'password': 'pw-ok'},
        }).encode('utf-8')
        trailing_obj_payload = valid_obj + b'\n' + valid_obj + b'\n'
        trailing_garbage_payload = valid_obj + b'\ntrailing warning\n'
        leading_warning_payload = b'Warning: noisy prefix\n' + valid_obj + b'\n'
        malformed_deleted_date_payload = json.dumps({
            'id': item_uuid,
            'type': 1,
            'name': 'b2-target',
            'deletedDate': False,
            'login': {'username': 'alice', 'password': 'pw-ok'},
        }).encode('utf-8')

        for raw_payload in (
            invalid_utf8_payload,
            dup_top_key_payload,
            dup_nested_key_payload,
            trailing_obj_payload,
            trailing_garbage_payload,
            leading_warning_payload,
            malformed_deleted_date_payload,
        ):
            raw_get_path.write_bytes(raw_payload)
            calls.write_text('')
            with pytest.raises(VaultMalformedResponseError):
                adapter.rename_item(
                    name='b2-target',
                    new_name='b2-renamed',
                    timeout_seconds=20.0,
                )
            logged = [json.loads(line) for line in calls.read_text().splitlines()]
            assert not any(cmd[0] == 'edit' for cmd in logged)

        # Also verify via HTTP `/v1/secrets/rename` for the 0xff payload: returns 503 and 0 edits.
        raw_get_path.write_bytes(invalid_utf8_payload)
        calls.write_text('')
        st_http, _, b_http = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'b2-target', 'new_name': 'b2-renamed'}).encode(),
            headers=headers,
        )
        assert st_http == 503 and b_http['error']['code'] == 'unavailable'
        assert not any(json.loads(line)[0] == 'edit' for line in calls.read_text().splitlines())
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round8_b3_strict_uuid_validated_before_index_and_on_all_fetch_paths(harness):
    """Review pass 8 BLOCKER 3:
    - Validate `_is_strict_uuid` BEFORE inserting into `self._index`; keep malformed
      name matches as collision blockers (`""`), NEVER usable fetch entries.
    - Extending B3: with 60s index TTL + sync reuse, supply a synthetic secret canary as
      the listed ID -> rename raises `VaultMalformedResponseError` -> switch listing to empty
      within index TTL -> same-name fetch MUST NOT pass the canary to `bw get item`.
    - Enforce `_is_strict_uuid` right before `bw get item` argv on BOTH cached and cold get
      paths (including direct `item_id`, warm index, and mixed valid+malformed collisions).
    """
    from dataclasses import replace
    from garak.errors import ItemNotFoundError, VaultMalformedResponseError
    from garak.vault import BitwardenCLIAdapter, FieldSelector
    from tests.conftest import LeakScanner

    root = harness.home_dir.parent
    script = root / 'bw-r8-b3'
    state = root / 'r8-b3-state.json'
    calls = root / 'r8-b3-calls.jsonl'
    canary = 'SYNTHETIC-CANARY-SECRET-ID-R8-NEVER-IN-ARGV-918273'
    good_uuid = 'eeee5555-5555-4555-8555-000000000805'
    state.write_text(json.dumps({
        'items': [
            {'id': good_uuid, 'type': 1, 'name': 'good-item', 'login': {'password': 'pw-good'}},
            {'id': canary, 'type': 1, 'name': 'malformed-item', 'login': {'password': 'pw-bad'}},
        ]
    }))
    script.write_text(f'''#!/usr/bin/env python3
import json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r8-b3')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps(st['items']))
elif a[0] == 'get' and a[1] == 'item':
    matches = [x for x in st['items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=60.0,
        item_index_ttl_seconds=60.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)

    # 1. Rename sees synthetic secret canary as listed ID -> raises VaultMalformedResponseError,
    #    does NOT store canary in `_index`, keeps `""` collision blocker, and runs 0 `get`/`edit` calls.
    calls.write_text('')
    with pytest.raises(VaultMalformedResponseError):
        adapter.rename_item(
            name='malformed-item',
            new_name='clean-dest',
            timeout_seconds=20.0,
        )
    assert adapter._index is not None
    assert adapter._index.get('good-item') == [good_uuid]
    assert adapter._index.get('malformed-item') == ['']
    assert canary not in json.dumps(adapter._index)
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] in ('get', 'edit') for x in calls.read_text().splitlines())

    # 2. While malformed listing is still present, fetch (within TTL) raises VaultMalformedResponseError
    #    and spawns ZERO `bw get item` calls.
    calls.write_text('')
    with pytest.raises(VaultMalformedResponseError):
        adapter.fetch_field(
            'malformed-item',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] == 'get' for x in calls.read_text().splitlines())

    # 3. Re-trigger rename so `_index` is warm again, then switch listing to empty `[]` within 60s TTL!
    #    Same-name fetch MUST NOT pass the canary to `bw get item`.
    with pytest.raises(VaultMalformedResponseError):
        adapter.rename_item(
            name='malformed-item',
            new_name='clean-dest',
            timeout_seconds=20.0,
        )
    assert adapter._index is not None and adapter._index.get('malformed-item') == ['']
    state.write_text(json.dumps({'items': []}))
    calls.write_text('')
    with pytest.raises(ItemNotFoundError):
        adapter.fetch_field(
            'malformed-item',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] == 'get' for x in calls.read_text().splitlines())

    # 4. Mixed valid UUID + canary under the same name: warm index keeps [good_uuid, ""] collision
    #    blocker (never a usable single-entry cache hit); fetch raises VaultMalformedResponseError with 0 gets.
    state.write_text(json.dumps({
        'items': [
            {'id': good_uuid, 'type': 1, 'name': 'mixed-canary', 'login': {'password': 'pw-good'}},
            {'id': canary, 'type': 1, 'name': 'mixed-canary', 'login': {'password': 'pw-bad'}},
        ]
    }))
    with pytest.raises(VaultMalformedResponseError):
        adapter.rename_item(name='mixed-canary', new_name='clean-dest', timeout_seconds=20.0)
    assert adapter._index is not None and adapter._index.get('mixed-canary') == [good_uuid, '']
    calls.write_text('')
    with pytest.raises(VaultMalformedResponseError):
        adapter.fetch_field(
            'mixed-canary',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] == 'get' for x in calls.read_text().splitlines())

    # 5. Defense-in-depth on BOTH cached and cold get paths right before `bw get item` argv:
    #    direct `item_id=canary` AND manually poisoned warm `_index` both raise
    #    VaultMalformedResponseError with 0 `bw get item` calls.
    calls.write_text('')
    with pytest.raises(VaultMalformedResponseError):
        adapter.fetch_field(
            'good-item',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
            item_id=canary,
        )
    adapter._index = {'poisoned-item': [canary]}
    adapter._index_built_at = harness.clock.monotonic()
    with pytest.raises(VaultMalformedResponseError):
        adapter.fetch_field(
            'poisoned-item',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] == 'get' for x in calls.read_text().splitlines())

    # Cold adapter (item_index_ttl_seconds=0) with malformed listing also rejects before `bw get item`.
    cfg_cold = replace(cfg, item_index_ttl_seconds=0.0, fetch_sync_max_age_seconds=0.0)
    cold_adapter = BitwardenCLIAdapter(cfg_cold, harness.master_provider, clock=harness.clock)
    state.write_text(json.dumps({
        'items': [{'id': canary, 'type': 1, 'name': 'cold-malformed', 'login': {'password': 'pw'}}]
    }))
    calls.write_text('')
    with pytest.raises(VaultMalformedResponseError):
        cold_adapter.fetch_field(
            'cold-malformed',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
    assert canary not in calls.read_text()
    assert not any(json.loads(x)[0] == 'get' for x in calls.read_text().splitlines())

    scanner = LeakScanner(sentinels=[canary])
    scanner.scan_tree(cfg.home_dir)


def test_round9_b1_json_scalars_before_or_after_array_never_retire_reservations(harness):
    """Review pass 9 BLOCKER 1:
    - Any extra JSON document — including JSON scalars (`null`, `0`, `"x"`, `true`, `false`)
      before OR after a listing array — MUST be rejected by `parse_bw_json()` and MUST NEVER
      retire either create (`committed`) or rename (`unresolved`) reservations.
    - Across adapter restart, reservations remain intact in the ledger and a subsequent retry
      with an empty listing `[]` MUST STILL fail closed (`pending_mutation_unreconciled`)
      with ZERO duplicate `bw create` / `bw edit` calls.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter, parse_bw_json

    # Direct parser checks for scalars before/after array and object.
    for scalar in (b'null', b'0', b'-1.5', b'"x"', b'true', b'false', b'NaN', b'Infinity', b'1e400'):
        with pytest.raises(ValueError):
            parse_bw_json(b'[]\n' + scalar + b'\n', expected_start='[', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(scalar + b'\n[]\n', expected_start='[', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(b'{}\n' + scalar + b'\n', expected_start='{', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(scalar + b'\n{}\n', expected_start='{', decode_errors='strict')

    root = harness.home_dir.parent
    script = root / 'bw-r9-b1'
    state = root / 'r9-b1-state.json'
    calls = root / 'r9-b1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000000901'
    rename_uuid = 'aaaa2222-2222-4222-8222-000000000902'
    state.write_text(json.dumps({
        'folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'list_raw': '[]\n',
        'get_item': None,
        'edit_fail': False,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r9-b1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'folders':
    print(json.dumps(st['folders']))
elif a[0] == 'list' and a[1] == 'items':
    sys.stdout.write(st['list_raw'])
    sys.stdout.flush()
elif a[0] == 'get' and a[1] == 'item':
    print(json.dumps(st['get_item']))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"bbbb3333-3333-4333-8333-{{st['seq']:012x}}"
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    if st.get('edit_fail'):
        sys.stderr.write('transient edit failure after commit\\n')
        sys.exit(1)
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    harness.service.config = cfg
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        def _update_state(**updates):
            st_db = json.loads(state.read_text())
            st_db.update(updates)
            state.write_text(json.dumps(st_db))

        # --- Part 1: Committed create reservation vs trailing/leading JSON scalars ---
        adapter1 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter1
        calls.write_text('')
        st_c1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r9-b1-created', 'type': 'login', 'password': 'pw-1'}).encode(),
            headers=headers,
        )
        assert st_c1 == 201
        ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger['reservations']) == 1
        created_uuid = ledger['reservations'][0]['target_id']
        assert ledger['reservations'][0]['status'] == 'committed'

        trashed_arr = json.dumps([
            {'id': created_uuid, 'type': 1, 'name': 'r9-b1-created', 'deletedDate': '2026-01-01T00:00:00.000Z'}
        ])
        for scalar in ('null', '0', '"x"', 'true', 'false'):
            for bad_raw in (f'{trashed_arr}\n{scalar}\n', f'{scalar}\n{trashed_arr}\n'):
                restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
                harness.service.vault = restarted
                _update_state(list_raw=bad_raw)
                calls.write_text('')
                st_retry, _, _ = harness.http_request(
                    'POST',
                    '/v1/secrets/create',
                    body=json.dumps({'name': 'r9-b1-created', 'type': 'login', 'password': 'pw-dup'}).encode(),
                    headers=headers,
                )
                assert st_retry == 503
                assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
                ledger_now = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
                assert len(ledger_now['reservations']) == 1
                assert ledger_now['reservations'][0]['target_id'] == created_uuid

        # Restart with empty listing -> committed create reservation MUST STILL block duplicate!
        restarted_empty = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_empty
        _update_state(list_raw='[]\n')
        calls.write_text('')
        st_emp, _, b_emp = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r9-b1-created', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_emp == 503 and b_emp['error']['code'] == 'unavailable'
        rec = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_emp['request_id']][-1]
        assert rec['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        # Cleanly retire the create reservation before testing unresolved rename reservation.
        _update_state(list_raw=trashed_arr + '\n')
        restarted_empty.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=20.0)
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # --- Part 2: Unresolved rename reservation vs destination listing + JSON scalars ---
        src_item = {
            'id': rename_uuid,
            'type': 1,
            'name': 'r9-b1-src',
            'login': {'username': 'alice', 'password': 'pw-src'},
        }
        _update_state(list_raw=json.dumps([src_item]) + '\n', get_item=src_item, edit_fail=True)
        adapter_ren = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter_ren
        calls.write_text('')
        with pytest.raises(VaultUnavailableError):
            adapter_ren.rename_item(name='r9-b1-src', new_name='r9-b1-dest', timeout_seconds=20.0)
        assert sum(json.loads(x)[:2] == ['edit', 'item'] for x in calls.read_text().splitlines()) == 1
        ren_ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ren_ledger['reservations']) == 1
        assert ren_ledger['reservations'][0]['kind'] == 'rename'
        assert ren_ledger['reservations'][0]['status'] == 'unresolved'
        assert ren_ledger['reservations'][0]['target_id'] == rename_uuid

        dest_arr = json.dumps([
            {'id': rename_uuid, 'type': 1, 'name': 'r9-b1-dest', 'login': {'username': 'alice', 'password': 'pw-src'}}
        ])
        _update_state(edit_fail=False)
        for scalar in ('null', '0', '"x"', 'true', 'false'):
            for bad_raw in (f'{dest_arr}\n{scalar}\n', f'{scalar}\n{dest_arr}\n'):
                restarted_ren = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
                harness.service.vault = restarted_ren
                _update_state(list_raw=bad_raw)
                calls.write_text('')
                st_r, _, _ = harness.http_request(
                    'POST',
                    '/v1/secrets/create',
                    body=json.dumps({'name': 'r9-b1-dest', 'type': 'login', 'password': 'pw-other'}).encode(),
                    headers=headers,
                )
                assert st_r == 503
                assert not any(json.loads(x)[0] in ('create', 'edit') for x in calls.read_text().splitlines())
                ren_still = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
                assert len(ren_still['reservations']) == 1
                assert ren_still['reservations'][0]['kind'] == 'rename'
                assert ren_still['reservations'][0]['status'] == 'unresolved'

        # Restart with empty listing -> unresolved rename guard MUST STILL block create & edit!
        restarted_ren_empty = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_ren_empty
        _update_state(list_raw='[]\n')
        calls.write_text('')
        st_re, _, b_re = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r9-b1-dest', 'type': 'login', 'password': 'pw-other'}).encode(),
            headers=headers,
        )
        assert st_re == 503 and b_re['error']['code'] == 'unavailable'
        rec_re = [r for r in harness.read_all_audit_records() if r.get('request_id') == b_re['request_id']][-1]
        assert rec_re['reason'] == 'pending_mutation_unreconciled'
        assert not any(json.loads(x)[0] in ('create', 'edit') for x in calls.read_text().splitlines())
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round9_b2_invalid_iso_timezone_offsets_stay_malformed_and_retain_guards(harness):
    """Review pass 9 BLOCKER 2:
    - `_classify_deleted_date()` rejects out-of-range timezone offset hours (>23) and minutes (>59)
      for both `+` and `-` signs (e.g. `+01:99`, `-01:99`, `+24:00`, `-25:00`) BEFORE `fromisoformat()`.
    - Such rows stay classified as `"malformed"`, retain collision-blocking, and NEVER retire
      either create or rename reservations across restart and empty-listing retry.
    """
    from dataclasses import replace
    from garak.errors import TargetNameExistsError, VaultUnavailableError
    from garak.vault import BitwardenCLIAdapter, _classify_deleted_date

    invalid_offsets = (
        '2026-01-01T00:00:00+01:99',
        '2026-01-01T00:00:00-01:99',
        '2026-01-01T00:00:00+01:60',
        '2026-01-01T00:00:00-01:60',
        '2026-01-01T00:00:00+24:00',
        '2026-01-01T00:00:00-24:00',
        '2026-01-01T00:00:00+25:00',
        '2026-01-01T00:00:00-25:00',
        '2026-01-01T00:00:00.1234567+01:99',
        '2026-01-01T24:00:00Z',
    )
    for bad_ts in invalid_offsets:
        assert _classify_deleted_date(bad_ts) == 'malformed', bad_ts
    for good_ts in (
        '2026-01-01T00:00:00Z',
        '2026-01-01T00:00:00+00:00',
        '2026-01-01T00:00:00-00:00',
        '2026-01-01T23:59:59+23:59',
        '2026-01-01T23:59:59-23:59',
        '2026-01-01',
    ):
        assert _classify_deleted_date(good_ts) == 'trashed', good_ts
    assert _classify_deleted_date(None) == 'live'

    root = harness.home_dir.parent
    script = root / 'bw-r9-b2'
    state = root / 'r9-b2-state.json'
    calls = root / 'r9-b2-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000000911'
    rename_uuid = 'aaaa2222-2222-4222-8222-000000000912'
    other_uuid = 'aaaa3333-3333-4333-8333-000000000913'
    state.write_text(json.dumps({
        'folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'items': [],
        'get_item': None,
        'sync_fail_after_edit': False,
        'edit_done': False,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r9-b2')
elif a[0] == 'sync':
    if st.get('sync_fail_after_edit') and st.get('edit_done'):
        sys.stderr.write('post-edit sync unavailable\\n')
        sys.exit(1)
    print('Synced')
elif a[0] == 'list' and a[1] == 'folders':
    print(json.dumps(st['folders']))
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps(st['items']))
elif a[0] == 'get' and a[1] == 'item':
    print(json.dumps(st['get_item']))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"bbbb4444-4444-4444-8444-{{st['seq']:012x}}"
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['edit_done'] = True
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    harness.service.config = cfg
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        def _update_state(**updates):
            st_db = json.loads(state.read_text())
            st_db.update(updates)
            state.write_text(json.dumps(st_db))

        # --- Part 1: Create committed reservation with + and - invalid timezone offsets ---
        adapter1 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter1
        st_c1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r9-b2-create', 'type': 'login', 'password': 'pw-1'}).encode(),
            headers=headers,
        )
        assert st_c1 == 201
        created_uuid = json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'][0]['target_id']

        for bad_ts in (
            '2026-01-01T00:00:00+01:99',
            '2026-01-01T00:00:00-01:99',
            '2026-01-01T00:00:00+24:00',
            '2026-01-01T00:00:00-25:00',
        ):
            restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
            harness.service.vault = restarted
            _update_state(items=[
                {'id': created_uuid, 'type': 1, 'name': 'r9-b2-create', 'deletedDate': bad_ts}
            ])
            calls.write_text('')
            st_dup, _, b_dup = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': 'r9-b2-create', 'type': 'login', 'password': 'pw-dup'}).encode(),
                headers=headers,
            )
            assert st_dup == 409 and b_dup['error']['code'] == 'conflict'
            assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
            ledger_now = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert len(ledger_now['reservations']) == 1
            assert ledger_now['reservations'][0]['target_id'] == created_uuid

        # Restart with empty listing -> create guard still intact!
        restarted_emp = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_emp
        _update_state(items=[])
        calls.write_text('')
        st_emp, _, b_emp = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r9-b2-create', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_emp == 503 and b_emp['error']['code'] == 'unavailable'
        assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())

        # Retire create reservation with a valid trashed timestamp before Part 2.
        _update_state(items=[
            {'id': created_uuid, 'type': 1, 'name': 'r9-b2-create', 'deletedDate': '2026-01-01T00:00:00+01:30'}
        ])
        restarted_emp.list_items(arrival_monotonic=harness.clock.monotonic(), timeout_seconds=20.0)
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

        # --- Part 2: Committed rename reservation with + and - invalid timezone offsets ---
        src_item = {
            'id': rename_uuid,
            'type': 1,
            'name': 'r9-b2-src',
            'login': {'username': 'alice', 'password': 'pw-src'},
        }
        other_item = {
            'id': other_uuid,
            'type': 1,
            'name': 'r9-b2-other',
            'login': {'username': 'bob', 'password': 'pw-bob'},
        }
        _update_state(
            items=[src_item, other_item],
            get_item=src_item,
            sync_fail_after_edit=True,
            edit_done=False,
        )
        adapter_ren = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = adapter_ren
        with pytest.raises(VaultUnavailableError):
            adapter_ren.rename_item(name='r9-b2-src', new_name='r9-b2-dest', timeout_seconds=20.0)
        ren_ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ren_ledger['reservations']) == 1
        assert ren_ledger['reservations'][0]['kind'] == 'rename'
        assert ren_ledger['reservations'][0]['status'] == 'committed'
        assert ren_ledger['reservations'][0]['target_id'] == rename_uuid

        _update_state(sync_fail_after_edit=False)
        for bad_ts in (
            '2026-01-01T00:00:00+01:99',
            '2026-01-01T00:00:00-01:99',
            '2026-01-01T00:00:00+24:00',
            '2026-01-01T00:00:00-25:00',
        ):
            restarted_ren = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
            harness.service.vault = restarted_ren
            _update_state(items=[
                {'id': rename_uuid, 'type': 1, 'name': 'r9-b2-dest', 'deletedDate': bad_ts},
                other_item,
            ])
            calls.write_text('')
            with pytest.raises(TargetNameExistsError):
                restarted_ren.rename_item(name='r9-b2-other', new_name='r9-b2-dest', timeout_seconds=20.0)
            assert not any(json.loads(x)[0] == 'edit' for x in calls.read_text().splitlines())
            ren_still = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
            assert len(ren_still['reservations']) == 1
            assert ren_still['reservations'][0]['kind'] == 'rename'
            assert ren_still['reservations'][0]['target_id'] == rename_uuid

        # Restart with empty listing (only other_item) -> committed rename reservation STILL blocks!
        restarted_ren_emp = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_ren_emp
        _update_state(items=[other_item])
        calls.write_text('')
        with pytest.raises(VaultUnavailableError, match='pending_mutation_unreconciled'):
            restarted_ren_emp.rename_item(name='r9-b2-other', new_name='r9-b2-dest', timeout_seconds=20.0)
        assert not any(json.loads(x)[0] == 'edit' for x in calls.read_text().splitlines())
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round9_b3_non_rfc8259_whitespace_and_control_bytes_rejected(harness):
    """Review pass 9 BLOCKER 3:
    - Trailing/leading control bytes like `0x1e` (record separator) and `0x0b` (vertical tab),
      as well as `0x0c` and U+00A0, MUST NOT be stripped by Python `.strip()`.
    - On rename (`bw get item`), they raise `VaultMalformedResponseError` immediately with
      ZERO `bw edit` calls and NO dangling reservation.
    - On create receipt parsing (`bw create item`), they raise `create_malformed_response`
      (and never confirm the reservation).
    - On `parse_bw_json()`, they are likewise rejected while valid RFC 8259 whitespace
      (`' '`, `'\\t'`, `'\\r'`, `'\\n'`) remains accepted.
    """
    from dataclasses import replace
    from garak.errors import VaultMalformedResponseError, VaultUnavailableError
    from garak.vault import (
        BitwardenCLIAdapter,
        _parse_strict_bw_create_object,
        _parse_strict_json_object,
        parse_bw_json,
    )

    item_uuid = 'dddd4444-4444-4444-8444-000000000903'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000000903'
    valid_obj = json.dumps({
        'object': 'item',
        'id': item_uuid,
        'type': 1,
        'name': 'r9-b3-item',
        'login': {'username': 'alice', 'password': 'pw-ok'},
    }).encode('utf-8')

    # RFC 8259 whitespace is accepted; non-RFC-8259 bytes are rejected.
    assert _parse_strict_json_object(b' \t\r\n' + valid_obj + b' \t\r\n')['id'] == item_uuid
    assert parse_bw_json(b' \t\r\n' + valid_obj + b' \t\r\n', expected_start='{', decode_errors='strict')['id'] == item_uuid
    for bad_ws in (b'\x1e', b'\x0b', b'\x0c', '\u00a0'.encode('utf-8')):
        with pytest.raises(ValueError):
            _parse_strict_json_object(valid_obj + bad_ws)
        with pytest.raises(ValueError):
            _parse_strict_json_object(bad_ws + valid_obj)
        with pytest.raises(ValueError):
            _parse_strict_bw_create_object(
                valid_obj + bad_ws,
                expected_name='r9-b3-item',
                expected_item_type=1,
                expected_object='item',
            )
        with pytest.raises(ValueError):
            parse_bw_json(valid_obj + bad_ws, expected_start='{', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(bad_ws + valid_obj, expected_start='{', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(b'[' + valid_obj + b']' + bad_ws, expected_start='[', decode_errors='strict')
        with pytest.raises(ValueError):
            parse_bw_json(b'[' + valid_obj + b']\n' + bad_ws + b'\n', expected_start='[', decode_errors='strict')

    # End-to-end rename (`bw get item`) and create (`bw create item`) with trailing 0x1e and 0x0b.
    root = harness.home_dir.parent
    script = root / 'bw-r9-b3'
    raw_get_path = root / 'r9-b3-get.bin'
    raw_create_path = root / 'r9-b3-create.bin'
    calls = root / 'r9-b3-calls.jsonl'
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r9-b3')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'folders':
    print(json.dumps([{{'id': {folder_uuid!r}, 'name': 'agent-created'}}]))
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps([{{'id': {item_uuid!r}, 'type': 1, 'name': 'r9-b3-item', 'login': {{'username': 'alice', 'password': 'pw-ok'}}}}]))
elif a[0] == 'get' and a[1] == 'item':
    sys.stdout.buffer.write(open({str(raw_get_path)!r}, 'rb').read())
    sys.stdout.buffer.flush()
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    sys.stdout.buffer.write(open({str(raw_create_path)!r}, 'rb').read())
    sys.stdout.buffer.flush()
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)

    for suffix in (b'\x1e', b'\x0b', b'\x0c', '\u00a0'.encode('utf-8')):
        for payload in (valid_obj + suffix, suffix + valid_obj):
            raw_get_path.write_bytes(payload)
            calls.write_text('')
            with pytest.raises(VaultMalformedResponseError):
                adapter.rename_item(name='r9-b3-item', new_name='r9-b3-renamed', timeout_seconds=20.0)
            assert not any(json.loads(line)[0] == 'edit' for line in calls.read_text().splitlines())
            if cfg.pending_mutations_path.exists():
                assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

    # Create receipt parsing with trailing 0x1e and 0x0b fails closed with create_malformed_response
    # and leaves reservation unresolved (never confirmed with target_id).
    for idx, suffix in enumerate((b'\x1e', b'\x0b')):
        item_name = f'r9-b3-create-{idx}'
        create_receipt = json.dumps({
            'object': 'item',
            'id': f'eeee5555-5555-4555-8555-00000000093{idx}',
            'type': 1,
            'name': item_name,
            'login': {'password': 'pw-c'},
        }).encode('utf-8') + suffix
        raw_create_path.write_bytes(create_receipt)
        with pytest.raises(VaultUnavailableError, match='create_malformed_response'):
            adapter.create_item(
                {'type': 1, 'name': item_name, 'login': {'password': 'pw-c'}},
                timeout_seconds=20.0,
            )
        ledger = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        matching = [r for r in ledger['reservations'] if r['key'] == item_name]
        assert len(matching) == 1
        assert matching[0]['status'] == 'unresolved'
        assert 'target_id' not in matching[0]


def test_round9_i1_fetch_verifies_returned_uuid_on_all_paths(harness):
    """Review pass 9 IMPORTANT 1:
    - On explicit ID fetch, cold lookup, and warm lookup, `bw get item <UUID_A>` returning an
      item with the same name and `<UUID_B>` (or absent/malformed `id`) MUST fail closed with
      `VaultMalformedResponseError`, NEVER return item B's secret, and invalidate stale `_index`.
    - Case-insensitive canonical UUID matches succeed on all three paths.
    """
    from dataclasses import replace
    from garak.errors import VaultMalformedResponseError
    from garak.vault import BitwardenCLIAdapter, FieldSelector

    root = harness.home_dir.parent
    script = root / 'bw-r9-i1'
    state = root / 'r9-i1-state.json'
    calls = root / 'r9-i1-calls.jsonl'
    uuid_a = 'aaaa1111-1111-4111-8111-00000000094a'
    uuid_b = 'bbbb2222-2222-4222-8222-00000000094b'
    pw_a = 'SECRET-PW-ITEM-A-94A'
    pw_b = 'SECRET-PW-ITEM-B-94B-MUST-NEVER-RETURN'

    state.write_text(json.dumps({
        'list_items': [
            {'id': uuid_a, 'type': 1, 'name': 'shared-name', 'login': {'username': 'u-a', 'password': pw_a}},
        ],
        'get_response': {
            'id': uuid_b,
            'type': 1,
            'name': 'shared-name',
            'login': {'username': 'u-b', 'password': pw_b},
        },
    }))
    script.write_text(f'''#!/usr/bin/env python3
import json, sys
st = json.load(open({str(state)!r}))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r9-i1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps(st['list_items']))
elif a[0] == 'get' and a[1] == 'item':
    print(json.dumps(st['get_response']))
else:
    sys.exit(1)
''')
    script.chmod(0o700)

    def _set_get_response(resp: dict):
        st_db = json.loads(state.read_text())
        st_db['get_response'] = resp
        state.write_text(json.dumps(st_db))

    # 1. Explicit selection (`item_id=uuid_a`) with mismatched, absent, and malformed returned IDs.
    cfg_warm = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=60.0,
        item_index_ttl_seconds=60.0,
        min_free_disk_bytes=0,
    )
    cfg_warm.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg_warm, harness.master_provider, clock=harness.clock)

    bad_responses = (
        {'id': uuid_b, 'type': 1, 'name': 'shared-name', 'login': {'password': pw_b}},
        {'type': 1, 'name': 'shared-name', 'login': {'password': pw_b}},
        {'id': 'not-a-uuid', 'type': 1, 'name': 'shared-name', 'login': {'password': pw_b}},
    )
    for bad_resp in bad_responses:
        _set_get_response(bad_resp)
        adapter._index = {'shared-name': [uuid_a]}
        adapter._index_built_at = harness.clock.monotonic()
        calls.write_text('')
        with pytest.raises(VaultMalformedResponseError):
            adapter.fetch_field(
                'shared-name',
                FieldSelector('password'),
                arrival_monotonic=harness.clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
                item_id=uuid_a,
            )
        get_cmds = [json.loads(line) for line in calls.read_text().splitlines() if json.loads(line)[0] == 'get']
        assert get_cmds == [['get', 'item', uuid_a, '--nointeraction']]
        assert adapter._index is None

    # 2. Cold lookup (`item_index_ttl_seconds=0.0`): listing returns uuid_a, get returns uuid_b / absent / malformed.
    cfg_cold = replace(cfg_warm, item_index_ttl_seconds=0.0, fetch_sync_max_age_seconds=0.0)
    cold_adapter = BitwardenCLIAdapter(cfg_cold, harness.master_provider, clock=harness.clock)
    for bad_resp in bad_responses:
        _set_get_response(bad_resp)
        calls.write_text('')
        with pytest.raises(VaultMalformedResponseError):
            cold_adapter.fetch_field(
                'shared-name',
                FieldSelector('password'),
                arrival_monotonic=harness.clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
            )
        get_cmds = [json.loads(line) for line in calls.read_text().splitlines() if json.loads(line)[0] == 'get']
        assert get_cmds == [['get', 'item', uuid_a, '--nointeraction']]
        assert cold_adapter._index is None

    # 3. Warm lookup: first populate warm `_index` via valid fetch, then swap get response to uuid_b / absent / malformed.
    for bad_resp in bad_responses:
        _set_get_response({'id': uuid_a, 'type': 1, 'name': 'shared-name', 'login': {'password': pw_a}})
        got = adapter.fetch_field(
            'shared-name',
            FieldSelector('password'),
            arrival_monotonic=harness.clock.monotonic(),
            timeout_seconds=20.0,
            max_value_bytes=65536,
        )
        assert got == pw_a
        assert adapter._index == {'shared-name': [uuid_a]}

        _set_get_response(bad_resp)
        calls.write_text('')
        with pytest.raises(VaultMalformedResponseError):
            adapter.fetch_field(
                'shared-name',
                FieldSelector('password'),
                arrival_monotonic=harness.clock.monotonic(),
                timeout_seconds=20.0,
                max_value_bytes=65536,
            )
        # Warm path went straight to `bw get item <uuid_a>` without relisting, failed closed, and invalidated `_index`.
        cmds = [json.loads(line) for line in calls.read_text().splitlines()]
        assert cmds == [['get', 'item', uuid_a, '--nointeraction']]
        assert adapter._index is None

    # 4. Case-insensitive UUID match succeeds on explicit, cold, and warm paths.
    _set_get_response({'id': uuid_a.upper(), 'type': 1, 'name': 'shared-name', 'login': {'password': pw_a}})
    assert adapter.fetch_field(
        'shared-name',
        FieldSelector('password'),
        arrival_monotonic=harness.clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
        item_id=uuid_a,
    ) == pw_a
    assert cold_adapter.fetch_field(
        'shared-name',
        FieldSelector('password'),
        arrival_monotonic=harness.clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
    ) == pw_a
    assert adapter.fetch_field(
        'shared-name',
        FieldSelector('password'),
        arrival_monotonic=harness.clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
    ) == pw_a
    assert adapter._index == {'shared-name': [uuid_a]}
    assert adapter.fetch_field(
        'shared-name',
        FieldSelector('password'),
        arrival_monotonic=harness.clock.monotonic(),
        timeout_seconds=20.0,
        max_value_bytes=65536,
    ) == pw_a


def test_round9_i2_nonfinite_float_overflow_rejected_on_parse_and_encode(harness):
    """Review pass 9 IMPORTANT 2:
    - JSON float overflow (e.g. `"extra":1e400`, `-1e400`, nested overflow) is rejected on
      strict parse AND `parse_bw_json()`.
    - `_encode_bw_payload()` serializes with `allow_nan=False`, and `rename_item` translates
      any parse/encode failure to `VaultMalformedResponseError` BEFORE reserving or spawning
      `bw edit` (ZERO `bw edit` calls and NO dangling reservation).
    """
    from dataclasses import replace
    from garak.errors import VaultMalformedResponseError
    from garak.vault import BitwardenCLIAdapter, _encode_bw_payload, parse_bw_json

    for bad_float in (float('inf'), float('-inf'), float('nan')):
        with pytest.raises(ValueError):
            _encode_bw_payload({'name': 'x', 'extra': bad_float})
    with pytest.raises(ValueError, match='non_finite_json_float'):
        parse_bw_json(b'{"extra":1e400}\n', expected_start='{', decode_errors='strict')
    with pytest.raises(ValueError, match='non_finite_json_float'):
        parse_bw_json(b'[{"extra":-1e400}]\n', expected_start='[', decode_errors='strict')

    root = harness.home_dir.parent
    script = root / 'bw-r9-i2'
    raw_get_path = root / 'r9-i2-get.bin'
    calls = root / 'r9-i2-calls.jsonl'
    item_uuid = 'cccc3333-3333-4333-8333-000000000951'
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r9-i2')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'items':
    print(json.dumps([{{'id': {item_uuid!r}, 'type': 1, 'name': 'r9-i2-item', 'login': {{'username': 'alice', 'password': 'pw-ok'}}}}]))
elif a[0] == 'get' and a[1] == 'item':
    sys.stdout.buffer.write(open({str(raw_get_path)!r}, 'rb').read())
    sys.stdout.buffer.flush()
elif a[0] == 'edit' and a[1] == 'item':
    sys.stdin.buffer.read()
    print(json.dumps({{'id': {item_uuid!r}, 'name': 'r9-i2-renamed'}}))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)

    overflow_payloads = (
        f'{{"id":"{item_uuid}","type":1,"name":"r9-i2-item","extra":1e400,"login":{{"password":"pw-ok"}}}}\n'.encode('utf-8'),
        f'{{"id":"{item_uuid}","type":1,"name":"r9-i2-item","extra":-1e400,"login":{{"password":"pw-ok"}}}}\n'.encode('utf-8'),
        f'{{"id":"{item_uuid}","type":1,"name":"r9-i2-item","nested":{{"val":1e309}},"login":{{"password":"pw-ok"}}}}\n'.encode('utf-8'),
    )
    for payload in overflow_payloads:
        raw_get_path.write_bytes(payload)
        calls.write_text('')
        with pytest.raises(VaultMalformedResponseError):
            adapter.rename_item(name='r9-i2-item', new_name='r9-i2-renamed', timeout_seconds=20.0)
        assert not any(json.loads(line)[0] == 'edit' for line in calls.read_text().splitlines())
        if cfg.pending_mutations_path.exists():
            assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []

    # Defense-in-depth: even if a non-finite float reaches `_encode_bw_payload` directly during
    # rename, `allow_nan=False` translates it to `VaultMalformedResponseError` before reserving/spawning.
    orig_get = adapter._get_item_by_id_locked
    try:
        adapter._get_item_by_id_locked = lambda _item_id, _deadline: {
            'id': item_uuid,
            'type': 1,
            'name': 'r9-i2-item',
            'extra': float('inf'),
            'login': {'password': 'pw-ok'},
        }
        calls.write_text('')
        with pytest.raises(VaultMalformedResponseError):
            adapter.rename_item(name='r9-i2-item', new_name='r9-i2-renamed', timeout_seconds=20.0)
        assert not any(json.loads(line)[0] == 'edit' for line in calls.read_text().splitlines())
        if cfg.pending_mutations_path.exists():
            assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []
    finally:
        adapter._get_item_by_id_locked = orig_get


def test_round10_b1_malformed_truncated_json_with_embedded_empty_array_rejected(harness):
    """Review pass 10 BLOCKER 1:
    - Truncated/malformed JSON containing an embedded `[]` (or `{}`) on a subsequent line
      MUST be rejected by `parse_bw_json()` instead of scanning inside the broken document
      and returning `[]`.
    - Duplicate detection during `create_item` MUST fail closed (HTTP 503, 0 `bw create`
      calls) on such corrupt CLI output rather than treating it as an empty listing.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter, parse_bw_json

    malformed_listings = (
        b'[{"id":"11111111-1111-4111-8111-000000001001","name":"existing","fields":\n[]\n',
        b'[\n  {\n    "id": "11111111-1111-4111-8111-000000001001",\n    "name": "existing",\n    "fields":\n[]\n',
        b'[\n[]\n',
        b'[{"id":"11111111-1111-4111-8111-000000001001","bad": tru\n[]\n',
        b'}\n[]\n',
        b']\n[]\n',
        b',\n[]\n',
    )
    for raw in malformed_listings:
        with pytest.raises(ValueError):
            parse_bw_json(raw, expected_start='[', decode_errors='strict')

    malformed_objects = (
        b'{"id":"11111111-1111-4111-8111-000000001001","login":\n{"username":"u","password":"p"}\n',
        b'{\n{}\n',
    )
    for raw in malformed_objects:
        with pytest.raises(ValueError):
            parse_bw_json(raw, expected_start='{', decode_errors='strict')

    root = harness.home_dir.parent
    script = root / 'bw-r10-b1'
    raw_list_path = root / 'r10-b1-list.bin'
    calls = root / 'r10-b1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000001001'
    raw_list_path.write_bytes(malformed_listings[0])
    script.write_text(f'''#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r10-b1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'folders':
    print(json.dumps([{{'id': {folder_uuid!r}, 'name': 'agent-created'}}]))
elif a[0] == 'list' and a[1] == 'items':
    sys.stdout.buffer.write(open({str(raw_list_path)!r}, 'rb').read())
    sys.stdout.buffer.flush()
elif a[0] == 'create' and a[1] == 'item':
    print(json.dumps({{'object': 'item', 'id': 'bbbb2222-2222-4222-8222-000000001002', 'type': 1, 'name': 'existing'}}))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        for payload in malformed_listings[:4]:
            raw_list_path.write_bytes(payload)
            calls.write_text('')
            st, _, body = harness.http_request(
                'POST',
                '/v1/secrets/create',
                body=json.dumps({'name': 'existing', 'type': 'login', 'password': 'pw-dup'}).encode(),
                headers=headers,
            )
            assert st == 503 and body['error']['code'] == 'unavailable'
            assert not any(json.loads(x)[0] == 'create' for x in calls.read_text().splitlines())
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round10_i1_committed_rename_reservation_retires_on_reconcile_and_external_rename(
    harness,
):
    """Review pass 10 IMPORTANT 1 (updated for Review pass 11 BLOCKER 1):
    - Part 1: A successful rename A -> B keeps its committed rename reservation after
      post-edit sync (which does not verify the listing). After an external client renames
      that UUID B -> C and Garak restarts, reconciliation observes C (!= source_key A and
      != destination B), retires the committed reservation, and neither creating B nor
      renaming C is blocked.
    - Part 2: Even if post-edit sync fails (`edit_committed_refresh_failed`), leaving a
      committed rename reservation on disk, reconciliation keeps blocking while the server
      still lags at A, and cleanly retires the committed reservation once an external client
      renames B -> C before Garak observes B — allowing both creating B and renaming C.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r10-i1'
    state = root / 'r10-i1-state.json'
    calls = root / 'r10-i1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000001010'
    uuid_1 = '11111111-1111-4111-8111-000000001011'
    uuid_2 = '22222222-2222-4222-8222-000000001012'
    state.write_text(json.dumps({
        'remote_folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'remote_items': [
            {'id': uuid_1, 'type': 1, 'name': 'item-A', 'login': {'username': 'u1', 'password': 'pw-1'}},
            {'id': uuid_2, 'type': 1, 'name': 'lag-A', 'login': {'username': 'u2', 'password': 'pw-2'}},
        ],
        'local_folders': [],
        'local_items': [],
        'fail_sync_after_edit': False,
        'edit_just_ran': False,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r10-i1')
elif a[0] == 'sync':
    if st.get('fail_sync_after_edit') and st.get('edit_just_ran'):
        st['edit_just_ran'] = False
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('simulated post-edit sync failure\\n')
        sys.exit(1)
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"33333333-3333-4333-8333-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    if not st.get('fail_sync_after_edit'):
        st['remote_items'] = [copy.deepcopy(obj) if it['id'] == a[2] else it for it in st['remote_items']]
    st['edit_just_ran'] = True
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # --- Part 1: Successful rename item-A -> item-B keeps reservation until listing reconciles ---
        st_r1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'item-A', 'new_name': 'item-B'}).encode(),
            headers=headers,
        )
        assert st_r1 == 200
        ledger_after_r1 = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert [
            (r['kind'], r['key'], r['status'], r['target_id'], r.get('source_key'))
            for r in ledger_after_r1['reservations']
        ] == [('rename', 'item-b', 'committed', uuid_1, 'item-a')]

        # External client renames uuid_1 from item-B -> item-C before any further Garak listing.
        st_db = json.loads(state.read_text())
        for it in st_db['remote_items']:
            if it['id'] == uuid_1:
                it['name'] = 'item-C'
        state.write_text(json.dumps(st_db))

        # Restart adapter: creating item-B and renaming item-C -> item-D both succeed!
        restarted_1 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_1
        st_create_b, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'item-B', 'type': 'login', 'password': 'pw-new-b'}).encode(),
            headers=headers,
        )
        assert st_create_b == 201
        st_ren_c, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'item-C', 'new_name': 'item-D'}).encode(),
            headers=headers,
        )
        assert st_ren_c == 200

        # --- Part 2: Committed rename lag-A -> lag-B with post-edit sync failure ---
        st_db = json.loads(state.read_text())
        st_db['edit_just_ran'] = False
        st_db['fail_sync_after_edit'] = True
        state.write_text(json.dumps(st_db))
        st_lag_ren, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'lag-A', 'new_name': 'lag-B'}).encode(),
            headers=headers,
        )
        assert st_lag_ren == 503
        ledger_lag = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert any(
            r['kind'] == 'rename' and r['status'] == 'committed' and r['target_id'] == uuid_2
            for r in ledger_lag['reservations']
        )

        # While server still lags at lag-A, restart STILL blocks creating lag-B and renaming uuid_2.
        st_db = json.loads(state.read_text())
        st_db['fail_sync_after_edit'] = False
        state.write_text(json.dumps(st_db))
        restarted_lag = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_lag
        st_still_blk, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'lag-B', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_still_blk == 503

        # External client renames uuid_2 from lag-B -> lag-C before Garak ever observes lag-B.
        st_db = json.loads(state.read_text())
        for it in st_db['remote_items']:
            if it['id'] == uuid_2:
                it['name'] = 'lag-C'
        state.write_text(json.dumps(st_db))

        # Restart and reconcile: committed reservation retires cleanly; creating lag-B and renaming lag-C succeed!
        restarted_2 = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_2
        st_create_lag_b, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'lag-B', 'type': 'login', 'password': 'pw-lag-b'}).encode(),
            headers=headers,
        )
        assert st_create_lag_b == 201
        st_ren_lag_c, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'lag-C', 'new_name': 'lag-D'}).encode(),
            headers=headers,
        )
        assert st_ren_lag_c == 200
        # The lag-B reservation retired on lag-C; lag-D remains committed until listing observes it.
        mid_res = json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
        assert [
            (r['kind'], r['key'], r['status'], r['target_id'], r.get('source_key'))
            for r in mid_res
            if r['kind'] == 'rename'
        ] == [('rename', 'lag-d', 'committed', uuid_2, 'lag-c')]
        catalog = restarted_2.list_items(
            arrival_monotonic=harness.clock.monotonic(), timeout_seconds=20.0
        )
        assert any(it.name == 'lag-D' for it in catalog.items)
        final_res = json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
        assert not any(r['kind'] == 'rename' for r in final_res)
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round10_i3_post_create_list_and_fetch_never_reuse_pre_mutation_sync(harness):
    """Review pass 10 IMPORTANT 3:
    - With `fetch_sync_max_age_seconds > 0`, a successful creation clears
      `_synced_since_last_mutation`, so an immediate `list_items` or `fetch_field`
      MUST run a fresh `bw sync` rather than reusing the pre-mutation sync and returning
      stale pre-creation state.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r10-i3'
    state = root / 'r10-i3-state.json'
    calls = root / 'r10-i3-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000001030'
    seed_uuid = '11111111-1111-4111-8111-000000001031'
    state.write_text(json.dumps({
        'remote_folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'remote_items': [
            {'id': seed_uuid, 'type': 1, 'name': 'r10-seed', 'login': {'username': 'u0', 'password': 'pw-seed'}},
        ],
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    # Note: `create item` updates ONLY remote_items (local_items stays stale until `bw sync` runs),
    # directly exposing any skipped post-mutation sync!
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r10-i3')
elif a[0] == 'sync':
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"22222222-2222-4222-8222-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # Warm adapter so _sync_ok is True and _last_sync_completed_at is fresh.
        st_seed, _, body_seed = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'r10-seed'}).encode(),
            headers=headers,
        )
        assert st_seed == 200 and body_seed['value'] == 'pw-seed'

        # 1. Create item, then IMMEDIATELY list_items without advancing the clock.
        st_c1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r10-created-for-list', 'type': 'login', 'password': 'pw-list'}).encode(),
            headers=headers,
        )
        assert st_c1 == 201
        assert adapter._synced_since_last_mutation is False

        calls.write_text('')
        catalog = adapter.list_items(
            arrival_monotonic=harness.clock.monotonic(), timeout_seconds=20.0
        )
        list_cmds = [json.loads(line)[:2] for line in calls.read_text().splitlines()]
        assert ['sync', '--nointeraction'] in list_cmds
        assert any(it.name == 'r10-created-for-list' for it in catalog.items)

        # 2. Create another item, then IMMEDIATELY fetch_field without advancing the clock.
        st_c2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r10-created-for-fetch', 'type': 'login', 'password': 'pw-fetch'}).encode(),
            headers=headers,
        )
        assert st_c2 == 201
        assert adapter._synced_since_last_mutation is False

        calls.write_text('')
        st_f, _, body_f = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({'name': 'r10-created-for-fetch'}).encode(),
            headers=headers,
        )
        assert st_f == 200 and body_f['value'] == 'pw-fetch'
        fetch_cmds = [json.loads(line)[:2] for line in calls.read_text().splitlines()]
        assert fetch_cmds[0] == ['sync', '--nointeraction']
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round11_b1_stale_post_edit_sync_keeps_committed_rename_reservation_and_blocks_create_after_restart(
    harness,
):
    """Review pass 11 BLOCKER 1:
    - Rename A -> B succeeds (`bw edit item` succeeds and post-edit `bw sync` succeeds),
      but due to replication lag the post-edit sync listing still shows source name A.
    - The committed rename reservation MUST remain in the ledger (not prematurely retired
      by bare post-edit sync).
    - After restart, creating B while the server still lists A MUST return 503 (not 201),
      never spawning `bw create item`, and keeping the reservation active.
    - Once reconciliation later observes destination name B, the reservation retires and
      creating B returns 409 (duplicate).
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r11-b1'
    state = root / 'r11-b1-state.json'
    calls = root / 'r11-b1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000001101'
    item_uuid = '11111111-1111-4111-8111-000000001102'
    state.write_text(json.dumps({
        'remote_folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'remote_items': [
            {'id': item_uuid, 'type': 1, 'name': 'r11-lag-A', 'login': {'username': 'u1', 'password': 'pw-1'}},
        ],
        'local_folders': [],
        'local_items': [],
        'lag_edit': True,
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r11-b1')
elif a[0] == 'sync':
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"33333333-3333-4333-8333-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    # Simulate replication lag: edit returns 0/JSON, post-edit sync also returns 0,
    # but remote_items still serves the pre-rename name A until replication catches up.
    if not st.get('lag_edit'):
        st['remote_items'] = [copy.deepcopy(obj) if it['id'] == a[2] else it for it in st['remote_items']]
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # Rename A -> B with successful (but stale/lagged) post-edit sync still listing A.
        st_ren, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'r11-lag-A', 'new_name': 'r11-lag-B'}).encode(),
            headers=headers,
        )
        assert st_ren == 200
        ledger_after_ren = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert [
            (r['kind'], r['key'], r['status'], r['target_id'], r.get('source_key'))
            for r in ledger_after_ren['reservations']
        ] == [('rename', 'r11-lag-b', 'committed', item_uuid, 'r11-lag-a')]

        # Restart adapter while server still lags and lists A: creating B MUST return 503 (not 201).
        calls.write_text('')
        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        st_dup, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r11-lag-B', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_dup == 503
        assert not any(json.loads(line)[0] == 'create' for line in calls.read_text().splitlines())
        ledger_still = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert [
            (r['kind'], r['key'], r['status'], r['target_id'], r.get('source_key'))
            for r in ledger_still['reservations']
        ] == [('rename', 'r11-lag-b', 'committed', item_uuid, 'r11-lag-a')]

        # Once replication catches up and server lists B, reconciliation retires the reservation
        # and creating B returns 409 (duplicate) rather than 503.
        st_db = json.loads(state.read_text())
        st_db['remote_items'][0]['name'] = 'r11-lag-B'
        state.write_text(json.dumps(st_db))
        restarted_caught_up = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_caught_up
        st_conflict, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'r11-lag-B', 'type': 'login', 'password': 'pw-dup2'}).encode(),
            headers=headers,
        )
        assert st_conflict == 409
        assert json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations'] == []
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_round11_i1_legacy_committed_rename_reservation_without_source_key_stays_protected(
    harness,
):
    """Review pass 11 IMPORTANT 1:
    - Legacy committed rename reservations without `source_key` (None / omitted) MUST NOT
      retire via the subsequent-external-rename branch while the server still lists A
      (or any non-destination live name).
    - Removing `source_key` from a committed rename reservation while the server still
      lists A keeps the reservation active and returns 503 on creating B.
    - The legacy reservation retires conservatively only when destination B or deletion
      of that UUID is observed.
    """
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-r11-i1'
    state = root / 'r11-i1-state.json'
    calls = root / 'r11-i1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000001111'
    uuid_1 = '11111111-1111-4111-8111-000000001112'
    uuid_2 = '22222222-2222-4222-8222-000000001113'
    state.write_text(json.dumps({
        'remote_folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'remote_items': [
            {'id': uuid_1, 'type': 1, 'name': 'legacy-A', 'login': {'username': 'u1', 'password': 'pw-1'}},
            {'id': uuid_2, 'type': 1, 'name': 'legacy-del-A', 'login': {'username': 'u2', 'password': 'pw-2'}},
        ],
        'local_folders': [],
        'local_items': [],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, copy, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-r11-i1')
elif a[0] == 'sync':
    st['local_folders'] = copy.deepcopy(st['remote_folders'])
    st['local_items'] = copy.deepcopy(st['remote_items'])
    json.dump(st, open(state_path, 'w'))
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st['local_' + a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['local_items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"44444444-4444-4444-8444-{{st['seq']:012x}}"
    st['remote_items'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'edit' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = a[2]
    # Keep remote_items lagging at source name A.
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # Create two committed rename reservations while server still lists their source names.
        st_r1, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'legacy-A', 'new_name': 'legacy-B'}).encode(),
            headers=headers,
        )
        assert st_r1 == 200
        st_r2, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/rename',
            body=json.dumps({'name': 'legacy-del-A', 'new_name': 'legacy-del-B'}).encode(),
            headers=headers,
        )
        assert st_r2 == 200

        # Strip `source_key` from both committed rename reservations to simulate legacy ledger entries.
        ledger_doc = json.loads(cfg.pending_mutations_path.read_text('utf-8'))
        assert len(ledger_doc['reservations']) == 2
        for res in ledger_doc['reservations']:
            res.pop('source_key', None)
        cfg.pending_mutations_path.write_text(json.dumps(ledger_doc), encoding='utf-8')

        # Restart adapter while server still lists legacy-A: creating legacy-B MUST return 503.
        calls.write_text('')
        restarted = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted
        st_blk_a, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'legacy-B', 'type': 'login', 'password': 'pw-dup'}).encode(),
            headers=headers,
        )
        assert st_blk_a == 503
        assert not any(json.loads(line)[0] == 'create' for line in calls.read_text().splitlines())
        active_keys = {
            r['key'] for r in json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
        }
        assert active_keys == {'legacy-b', 'legacy-del-b'}

        # Observing destination name retires uuid_1's legacy reservation (creating legacy-B -> 409).
        st_db = json.loads(state.read_text())
        for it in st_db['remote_items']:
            if it['id'] == uuid_1:
                it['name'] = 'legacy-B'
        state.write_text(json.dumps(st_db))
        restarted_dest = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_dest
        st_dup_b, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'legacy-B', 'type': 'login', 'password': 'pw-dup2'}).encode(),
            headers=headers,
        )
        assert st_dup_b == 409
        active_keys_after_dest = {
            r['key'] for r in json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
        }
        assert active_keys_after_dest == {'legacy-del-b'}

        # Observing deletion (deletedDate) retires uuid_2's legacy reservation (creating legacy-del-B -> 201).
        st_db = json.loads(state.read_text())
        for it in st_db['remote_items']:
            if it['id'] == uuid_2:
                it['deletedDate'] = '2026-12-25T12:00:00.000Z'
        state.write_text(json.dumps(st_db))
        restarted_del = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
        harness.service.vault = restarted_del
        st_create_del_b, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'legacy-del-B', 'type': 'login', 'password': 'pw-new'}).encode(),
            headers=headers,
        )
        assert st_create_del_b == 201
        assert [
            r for r in json.loads(cfg.pending_mutations_path.read_text('utf-8'))['reservations']
            if r['kind'] == 'rename'
        ] == []
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_auditor_h1_whitespace_new_name_rejected_and_ledger_validated_before_write(harness):
    """Security audit [H-1]:
    - HTTP POST /v1/secrets/rename rejects whitespace-only new_name with 400 bad_request
      and never touches bw or pending_mutations.json.
    - BitwardenCLIAdapter guards empty/whitespace-only names in create_item, rename_item,
      and _prepare_and_edit_rename_locked before any bw or ledger operation.
    - _save_mutation_ledger_locked validates entries via _validate_ledger_entries BEFORE
      writing pending_mutations.json so Garak can never write a ledger it refuses to reload.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.service import parse_and_validate_rename_body
    from garak.vault import BitwardenCLIAdapter

    for ws_name in ('   ', '\u00a0', '\u2003'):
        with pytest.raises(ValueError, match='^invalid_new_name$'):
            parse_and_validate_rename_body(
                'application/json',
                json.dumps({'name': 'src', 'new_name': ws_name}).encode('utf-8'),
                max_body_bytes=4096,
                max_item_name_bytes=256,
            )

    root = harness.home_dir.parent
    script = root / 'bw-auditor-h1'
    state = root / 'auditor-h1-state.json'
    calls = root / 'auditor-h1-calls.jsonl'
    folder_uuid = 'aaaa1111-1111-4111-8111-000000002001'
    src_uuid = '11111111-1111-4111-8111-000000002002'
    state.write_text(json.dumps({
        'folders': [{'id': folder_uuid, 'name': 'agent-created'}],
        'items': [
            {'id': src_uuid, 'type': 1, 'name': 'src', 'login': {'username': 'u1', 'password': 'pw-1'}},
        ],
        'seq': 1,
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-auditor-h1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    matches = [x for x in st['items'] if x.get('id') == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    st['seq'] += 1
    obj['object'] = 'item'
    obj['id'] = f"22222222-2222-4222-8222-{{st['seq']:012x}}"
    st['items'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(harness.config, bw_binary=str(script), vault_ca_cert=None, min_free_disk_bytes=0)
    cfg.home_dir.chmod(0o700)
    orig_cfg = harness.service.config
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    harness.service.config = cfg
    harness.service.vault = adapter
    try:
        writer = harness.service.admin_create_key(
            agent_id='writer', agent_name='Writer', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='writer', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + writer, 'Content-Type': 'application/json'}

        # 1) HTTP rename with whitespace-only new_name -> 400 bad_request, 0 bw calls, no ledger corruption.
        for ws_name in ('   ', '\u00a0'):
            st, _, body = harness.http_request(
                'POST',
                '/v1/secrets/rename',
                body=json.dumps({'name': 'src', 'new_name': ws_name}).encode('utf-8'),
                headers=headers,
            )
            assert st == 400
            assert body['error']['code'] == 'bad_request'
        assert not calls.exists() or calls.read_text() == ''
        assert not cfg.pending_mutations_path.exists()

        # 2) Direct adapter guards on create_item, rename_item, and _prepare_and_edit_rename_locked.
        with pytest.raises(ValueError, match='^invalid_name$'):
            adapter.create_item({'name': '   ', 'type': 1}, timeout_seconds=5.0)
        with pytest.raises(ValueError, match='^invalid_name$'):
            adapter.rename_item(name='src', new_name='   ', timeout_seconds=5.0)
        with pytest.raises(ValueError, match='^invalid_name$'):
            adapter._prepare_and_edit_rename_locked(
                harness.clock.monotonic() + 5.0,
                name='src',
                new_name='\u00a0',
                match_username=None,
                item_id=src_uuid,
                pinned_state={'target_id': src_uuid, 'edit_spawned': False, 'edit_committed': False},
                request_id='req_ws_guard',
            )
        assert not calls.exists() or calls.read_text() == ''
        assert not cfg.pending_mutations_path.exists()

        # 3) Ledger pre-write validation refuses to persist invalid entries and preserves existing ledger.
        valid_req = adapter._make_ledger_entry(
            kind='item',
            key='healthy-item',
            request_id='req_valid_1',
            phase='item_created',
            status='committed',
            target_id=src_uuid,
        )
        adapter._save_mutation_ledger_locked([], [valid_req])
        before_bytes = cfg.pending_mutations_path.read_bytes()

        bad_reservation = adapter._make_ledger_entry(
            kind='rename',
            key='',
            request_id='req_bad_res',
            phase='edit_spawned',
            status='unresolved',
            target_id=src_uuid,
        )
        with pytest.raises(VaultUnavailableError) as exc_info:
            adapter._save_mutation_ledger_locked([bad_reservation], [valid_req])
        assert exc_info.value.reason == 'pending_mutation_ledger_failed'
        assert cfg.pending_mutations_path.read_bytes() == before_bytes

        bad_request = adapter._make_ledger_entry(
            kind='item',
            key='',
            request_id='req_bad_req',
            phase='pre_spawn',
            status='aborted',
        )
        with pytest.raises(VaultUnavailableError) as exc_info2:
            adapter._save_mutation_ledger_locked([], [bad_request])
        assert exc_info2.value.reason == 'pending_mutation_ledger_failed'
        assert cfg.pending_mutations_path.read_bytes() == before_bytes

        # Existing valid ledger reloads cleanly and unrelated create succeeds.
        loaded_res, loaded_reqs = adapter._load_mutation_ledger_locked(create_dirs=False)
        assert loaded_res == []
        assert len(loaded_reqs) == 1
        st_ok, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'unrelated-new-secret', 'type': 'login', 'password': 'pw-ok'}).encode('utf-8'),
            headers=headers,
        )
        assert st_ok == 201
    finally:
        harness.service.vault = harness.vault
        harness.service.config = orig_cfg


def test_auditor_m1_invalid_utf8_bw_stdout_does_not_leak_secrets_on_exception_chain(harness):
    """Security audit [M-1]:
    - Strict UTF-8 decode failures in parse_bw_json and _parse_strict_json_object raise
      ValueError('bw_json_invalid_utf8') from None without retaining raw stdout bytes.
    - All strict parse VaultUnavailableError sites raise from None so exc.__cause__ is None
      and zero plaintext secret bytes survive anywhere on the exception or its cause/context chain.
    """
    from dataclasses import replace
    from garak.errors import VaultUnavailableError
    from garak.vault import (
        BitwardenCLIAdapter,
        FieldSelector,
        _parse_strict_json_object,
        parse_bw_json,
    )

    secret_str = 'SUPER-SECRET-X1-SENTINEL-98765'
    secret_bytes = secret_str.encode('ascii')
    item_uuid = '11111111-1111-4111-8111-000000003001'
    bad_obj_stdout = (
        json.dumps({'id': item_uuid, 'type': 1, 'name': 'x1-item', 'login': {'password': secret_str}})
        .encode('utf-8')
        + b'\xff\n'
    )
    bad_list_stdout = (
        json.dumps([{'id': item_uuid, 'type': 1, 'name': 'x1-item', 'login': {'password': secret_str}}])
        .encode('utf-8')
        + b'\xff\n'
    )

    def _assert_no_secret_on_exc_chain(exc: BaseException) -> None:
        assert exc.__cause__ is None
        seen: set[int] = set()
        stack: list[object] = [exc]
        while stack:
            cur = stack.pop()
            if cur is None or id(cur) in seen:
                continue
            seen.add(id(cur))
            if isinstance(cur, bytes):
                assert secret_bytes not in cur
            elif isinstance(cur, str):
                assert secret_str not in cur
            elif isinstance(cur, BaseException):
                assert secret_str not in repr(cur)
                assert secret_str not in str(cur)
                stack.extend(cur.args)
                stack.append(cur.__cause__)
                stack.append(cur.__context__)
                stack.extend(vars(cur).values())
            elif isinstance(cur, (list, tuple, set)):
                stack.extend(cur)
            elif isinstance(cur, dict):
                stack.extend(cur.keys())
                stack.extend(cur.values())

    with pytest.raises(ValueError, match='^bw_json_invalid_utf8$') as p_exc:
        parse_bw_json(bad_obj_stdout, expected_start='{', decode_errors='strict')
    _assert_no_secret_on_exc_chain(p_exc.value)
    assert p_exc.value.__context__ is None

    with pytest.raises(ValueError, match='^bw_json_invalid_utf8$') as s_exc:
        _parse_strict_json_object(bad_obj_stdout)
    _assert_no_secret_on_exc_chain(s_exc.value)
    assert s_exc.value.__context__ is None

    root = harness.home_dir.parent
    script = root / 'bw-auditor-m1'
    mode_path = root / 'auditor-m1-mode.txt'
    mode_path.write_text('bad_get_item')
    script.write_text(f'''#!/usr/bin/env python3
import json, sys
mode = open({str(mode_path)!r}).read().strip()
a = sys.argv[1:]
if a[0] == 'status':
    print(json.dumps({{'serverUrl': {harness.config.vault_url!r}, 'userEmail': {harness.config.vault_account!r}, 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-auditor-m1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list' and a[1] == 'items':
    if mode == 'bad_list_items':
        sys.stdout.buffer.write({bad_list_stdout!r})
        sys.stdout.buffer.flush()
    else:
        print(json.dumps([{{'id': {item_uuid!r}, 'type': 1, 'name': 'x1-item'}}]))
elif a[0] == 'list' and a[1] in ('folders', 'collections'):
    if mode == 'bad_list_folders':
        sys.stdout.buffer.write({bad_list_stdout!r})
        sys.stdout.buffer.flush()
    else:
        print('[]')
elif a[0] == 'get' and a[1] == 'item':
    sys.stdout.buffer.write({bad_obj_stdout!r})
    sys.stdout.buffer.flush()
else:
    sys.exit(1)
''')
    script.chmod(0o700)
    cfg = replace(
        harness.config,
        bw_binary=str(script),
        vault_ca_cert=None,
        min_free_disk_bytes=0,
        item_index_ttl_seconds=60.0,
    )
    cfg.home_dir.chmod(0o700)
    adapter = BitwardenCLIAdapter(cfg, harness.master_provider, clock=harness.clock)
    deadline = harness.clock.monotonic() + 10.0

    # Ensure unlocked session once.
    adapter._ensure_session_locked(deadline)

    # 1) _list_items_locked (bw list items invalid UTF-8)
    mode_path.write_text('bad_list_items')
    with pytest.raises(VaultUnavailableError) as e_list:
        adapter._list_items_locked(deadline)
    assert e_list.value.reason == 'list_items_invalid_json'
    _assert_no_secret_on_exc_chain(e_list.value)

    # 2) _get_item_by_id_locked (bw get item invalid UTF-8)
    mode_path.write_text('bad_get_item')
    with pytest.raises(VaultUnavailableError) as e_get:
        adapter._get_item_by_id_locked(item_uuid, deadline)
    assert e_get.value.reason == 'get_item_invalid_json'
    _assert_no_secret_on_exc_chain(e_get.value)

    # 3) _lookup_field_locked indexed fast path (bw get item invalid UTF-8)
    adapter._index = {'x1-item': [item_uuid]}
    adapter._index_built_at = harness.clock.monotonic()
    with pytest.raises(VaultUnavailableError) as e_lookup:
        adapter._lookup_field_locked(
            'x1-item',
            FieldSelector(kind='password', name=None),
            deadline=deadline,
            max_value_bytes=4096,
            use_index=True,
        )
    assert e_lookup.value.reason == 'get_item_invalid_json'
    _assert_no_secret_on_exc_chain(e_lookup.value)

    # 4) _find_agent_folder_id_locked (bw list folders invalid UTF-8)
    mode_path.write_text('bad_list_folders')
    with pytest.raises(VaultUnavailableError) as e_folder:
        adapter._find_agent_folder_id_locked(deadline)
    assert e_folder.value.reason == 'invalid_folders'
    _assert_no_secret_on_exc_chain(e_folder.value)

    # 5) _list_names_locked (bw list folders/collections invalid UTF-8)
    with pytest.raises(VaultUnavailableError) as e_names:
        adapter._list_names_locked(deadline, 'folders')
    assert e_names.value.reason == 'list_folders_invalid_json'
    _assert_no_secret_on_exc_chain(e_names.value)


def test_auditor_l1_parent_dir_fsync_uses_o_directory_and_o_nofollow(short_home, monkeypatch):
    """Security audit [L-1]: parent dir fsync opens use O_DIRECTORY | O_NOFOLLOW."""
    from garak.security import atomic_write_private_file, ensure_private_dir
    from garak.vault import BitwardenCLIAdapter

    expected_flags = (
        os.O_RDONLY
        | getattr(os, 'O_DIRECTORY', 0)
        | getattr(os, 'O_NOFOLLOW', 0)
    )
    opened: list[tuple[str, int]] = []
    real_open = os.open

    def spy_open(path, flags, *args, **kwargs):
        opened.append((str(path), flags))
        return real_open(path, flags, *args, **kwargs)

    cfg = GarakConfig(home_dir=short_home, allowed_peers=frozenset({'127.0.0.1'}))
    ensure_private_dir(cfg.home_dir)
    ensure_private_dir(cfg.state_dir, root=cfg.home_dir)
    target = cfg.state_dir / 'l1-test.json'

    monkeypatch.setattr(os, 'open', spy_open)
    atomic_write_private_file(target, b'{}\n', root=cfg.home_dir)
    parent_opens = [flags for p, flags in opened if p == str(cfg.state_dir)]
    assert parent_opens == [expected_flags]

    opened.clear()
    adapter = BitwardenCLIAdapter(cfg, master_provider=None, clock=FakeClock())
    adapter._state_dir_sync_needed = True
    adapter._sync_state_dir_if_needed_locked(strict=True)
    sync_opens = [flags for p, flags in opened if p == str(cfg.state_dir)]
    assert sync_opens == [expected_flags]
    assert adapter._state_dir_sync_needed is False


def test_auditor_l2_communicate_bounded_reap_uses_brief_floor(monkeypatch):
    """Security audit [L-2]: post-SIGKILL reaping uses a brief bounded floor (>= 0.05s)."""
    import subprocess
    import time
    from garak.master import _communicate_bounded

    proc = subprocess.Popen(
        ['python3', '-c', 'import time; time.sleep(10)'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    wait_timeouts: list[float | None] = []
    real_wait = proc.wait

    def spy_wait(timeout=None):
        wait_timeouts.append(timeout)
        return real_wait(timeout=timeout)

    monkeypatch.setattr(proc, 'wait', spy_wait)
    with pytest.raises(subprocess.TimeoutExpired):
        _communicate_bounded(
            proc,
            deadline=time.monotonic() + 0.02,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
        )
    assert wait_timeouts and wait_timeouts[0] is not None
    assert wait_timeouts[0] >= 0.05
