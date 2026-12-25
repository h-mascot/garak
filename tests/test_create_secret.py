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
    writer = key('data')
    service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
    reader = key('book')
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


def test_bitwarden_create_uses_folder_and_stdin():
    import base64
    import threading
    from garak.vault import BitwardenCLIAdapter

    adapter = object.__new__(BitwardenCLIAdapter)
    adapter._config = GarakConfig(fetch_sync_max_age_seconds=60.0)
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
    def run(args, *, timeout, session, input_bytes=None):
        calls.append((tuple(args), input_bytes))
        if args[:2] == ['list', 'items']:
            return 0, b'[]', b''
        if args[:2] == ['list', 'folders']:
            return 0, json.dumps(folders).encode('utf-8'), b''
        if args[:2] == ['create', 'folder']:
            assert json.loads(base64.b64decode(input_bytes)) == {'name': 'agent-created'}
            folders.append({'id': 'folder-id', 'name': 'agent-created'})
            return 0, b'{"id":"folder-id"}', b''
        if args[:2] == ['create', 'item']:
            payload = json.loads(base64.b64decode(input_bytes))
            assert payload['folderId'] == 'folder-id'
            return 0, b'{"id":"item-1"}', b''
        raise AssertionError(args)
    adapter._run_bw = run
    created_id = adapter.create_item({'name': 'x', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert created_id == 'item-1'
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
    obj['id'] = 'id-' + str(len(state[a[1] + 's']))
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
        writers = [client.key_create(agent_id=a, agent_name=a, scopes=[]) for a in ('Data', 'Book')]
        for agent in ('Data', 'Book'):
            client.role_set(agent_id=agent, role='read-write')
        reader = client.key_create(agent_id='Worf', agent_name='Worf', scopes=[])
        with pytest.raises(AdminClientError):
            client.role_set(agent_id='Worf', role='invalid')
        assert any(r['agent_id'] == 'worf' and r['role'] == 'read-only' for r in client.role_list()['roles'])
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
    record, token = store.create_key(agent_id='Data', agent_name='Data', scopes=[], created_at_iso='2026-01-01')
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
    worf = service.admin_create_key(agent_id='Worf', agent_name='Worf', scopes=[], peer_uid=os.geteuid())
    writer = service.admin_create_key(agent_id='Data', agent_name='Data', scopes=[], peer_uid=os.geteuid())
    service.admin_set_role(agent_id='Data', role='read-write', peer_uid=os.geteuid())
    body = json.dumps({'name': 'test', 'type': 'login', 'password': 'hidden'}).encode()
    def send(token):
        return service.handle_create(peer_ip='127.0.0.1', auth_header='Bearer ' + token, content_type='application/json', raw_body=body)
    assert send(worf['token']).status == 403
    def fail(record):
        raise AuditUnavailableError('unavailable')
    monkeypatch.setattr(service.audit, 'write', fail)
    assert send(writer['token']).status == 503
    assert not vault.items
    service.vault = harness.vault

@pytest.mark.parametrize('agent', ['data', 'book', 'henry', 'worf'])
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
    store.create_key(agent_id='Worf', agent_name='Worf', scopes=[], created_at_iso='2026-01-01')
    store.close()
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute('DROP TABLE agent_roles')
        conn.execute('ALTER TABLE keys ADD COLUMN can_write INTEGER NOT NULL DEFAULT 0')
        conn.execute('UPDATE keys SET can_write = 1')
    store = KeyStore(cfg.db_path, cfg.verifier_key_path, root=cfg.home_dir)
    try:
        assert store.get_agent_role(' WORF ') == 'read-write'
        assert 'can_write' not in {r[1] for r in store._conn.execute('PRAGMA table_info(keys)')}
    finally:
        store.close()


def test_encode_bw_payload_matches_bw_encode_utf8_json():
    import base64
    from garak.vault import _encode_bw_payload

    sample = {
        'name': 'Entity default-org machine credential — Worf',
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


def test_warm_enterprise_create_uses_fresh_sync_and_live_checks_without_encode(harness):
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-enterprise-create'
    state = root / 'enterprise-vault.json'
    calls = root / 'enterprise-calls.jsonl'
    seed_items = [{'id': 'seed-1', 'type': 1, 'name': 'seed/login', 'login': {'password': 'seed-pw'}}]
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
    print('enterprise-session')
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
        obj['id'] = f"folder-recreated-{{len(state['remote_folders']) + 1}}"
        state['remote_folders'].append(copy.deepcopy(obj))
        state['local_folders'].append(copy.deepcopy(obj))
    else:
        valid_folders = {{f['id'] for f in state['remote_folders']}}
        if obj.get('folderId') not in valid_folders:
            sys.stderr.write('Folder does not exist.\\n')
            sys.exit(1)
        obj['id'] = f"item-{{len(state['remote_items']) + 1}}"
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
            agent_id='data', agent_name='Data', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
        headers = {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}

        st, _, fetched = harness.http_request(
            'POST', '/v1/secrets/fetch', body=json.dumps({'name': 'seed/login'}).encode(), headers=headers
        )
        assert st == 200 and fetched['value'] == 'seed-pw'
        assert adapter._index is not None
        calls.write_text('')

        # Warm Enterprise create: runs 4 clean subprocesses (sync, list items, list folders, create item),
        # with 0 bw encode subprocesses and 0 redundant post-create bw sync subprocesses.
        harness.clock.advance(45.0)
        worf_secret = 'fixture-worf-token-9928'
        st, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': 'Entity default-org machine credential - Worf',
                'type': 'secure_note',
                'notes': f'MACHINE_TOKEN={worf_secret}',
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
        assert create_records[-1].get('item_id') == 'item-2'

        # Immediate fetch reuses the fresh sync from create_item (list + get, 0 syncs).
        calls.write_text('')
        st, _, got = harness.http_request(
            'POST',
            '/v1/secrets/fetch',
            body=json.dumps({
                'name': 'Entity default-org machine credential - Worf',
                'selector': {'kind': 'custom', 'name': 'MACHINE_TOKEN'},
            }).encode(),
            headers=headers,
        )
        assert st == 200 and got['value'] == worf_secret
        recorded_fetch = [json.loads(line) for line in calls.read_text().splitlines()]
        assert [c[:2] for c in recorded_fetch] == [['list', 'items'], ['get', 'item']]

        # Duplicate detection syncs and checks live items cleanly without spawning create item.
        calls.write_text('')
        st, _, dup_body = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({
                'name': '  entity default-org machine credential - worf  ',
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
        'items': [{'id': 'seed-1', 'type': 1, 'name': 'seed/login', 'login': {'password': 'pw'}}],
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
    obj['id'] = f"item-{{len(state['items']) + 1}}"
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
            agent_id='data', agent_name='Data', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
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
        agent_id='data', agent_name='Data', scopes=[], peer_uid=os.geteuid()
    )['token']
    service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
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
    """Round 2 B2 + I1 + I2:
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
        'remote_items': [{'id': 'seed-1', 'type': 1, 'name': 'seed', 'login': {'password': 'pw'}}],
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
        obj['id'] = f"folder-{{len(st['remote_folders']) + 1}}"
        st['remote_folders'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502; failed to unwrap session key\\n')
        sys.exit(1)
    if fmode == 'persist_then_timeout':
        obj['id'] = f"folder-{{len(st['remote_folders']) + 1}}"
        st['remote_folders'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        time.sleep(2.0)
        sys.exit(0)
    if fmode == 'malformed_empty':
        json.dump(st, open(state_path, 'w'))
        sys.exit(0)
    if fmode == 'malformed_no_id':
        json.dump(st, open(state_path, 'w'))
        print(json.dumps({{'name': 'agent-created', 'id': '   '}}))
        sys.exit(0)
    obj['id'] = f"folder-{{len(st['remote_folders']) + 1}}"
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    mode = st.get('item_mode', 'ok')
    st['item_mode'] = 'ok'
    if mode == 'ambiguous_502':
        obj['id'] = f"committed-{{len(st['remote_items']) + 1}}"
        st['remote_items'].append(copy.deepcopy(obj))
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway\\n')
        sys.exit(1)
    if mode == 'mixed_session_key_delayed':
        # Upstream accepted commit with delayed visibility, CLI emits mixed session-key diagnostic.
        obj['id'] = f"delayed-{{len(st['remote_items']) + 1}}"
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
        obj['id'] = f"timedout-{{len(st['remote_items']) + 1}}"
        st['pending_remote_items'].append(copy.deepcopy(obj))
        st['reveal_pending_on_sync'] = False
        json.dump(st, open(state_path, 'w'))
        time.sleep(2.0)
        sys.exit(0)
    if mode == 'malformed_empty':
        json.dump(st, open(state_path, 'w'))
        sys.exit(0)
    if mode == 'malformed_missing_id':
        json.dump(st, open(state_path, 'w'))
        print(json.dumps({{'object': 'item', 'name': obj['name'], 'id': ''}}))
        sys.exit(0)
    obj['id'] = f"item-{{len(st['remote_items']) + 1}}"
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
            adapter.create_item({'name': 'timed-out-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=5.0, deadline=harness.clock.monotonic() + 0.15)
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
        #    and next create_item syncs and reuses the single persisted folder without creating a second one!
        st = json.loads(state.read_text())
        st['remote_folders'] = []
        st['folder_mode'] = 'malformed_empty'
        state.write_text(json.dumps(st))
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
        assert adapter._sync_ok is True and adapter._index is not None
        with pytest.raises(VaultUnavailableError, match='create_malformed_response'):
            adapter.create_item({'name': 'bad-folder-json', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert adapter._sync_ok is False and adapter._index is None

        st = json.loads(state.read_text())
        st['folder_mode'] = 'malformed_no_id'
        state.write_text(json.dumps(st))
        with pytest.raises(VaultUnavailableError, match='create_malformed_response'):
            adapter.create_item({'name': 'bad-folder-id', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
        assert adapter._sync_ok is False and adapter._index is None

        st = json.loads(state.read_text())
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
        assert created_id.startswith('item-')
        logged_f2 = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
        assert sum(c == ['create', 'folder'] for c in logged_f2) == 0
        assert len(json.loads(state.read_text())['remote_folders']) == 1

        # 5. I1: Exit 0 malformed output on `bw create item` returns HTTP 503 (never 201) and clears `_sync_ok` + `_index`.
        writer = harness.service.admin_create_key(
            agent_id='data', agent_name='Data', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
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
    """Round 2 B1 + I2 + I4:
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
        {'id': 'seed-1', 'type': 1, 'name': 'seed', 'login': {'password': 'pw-1'}},
        {'id': 'del-1', 'type': 1, 'name': 'deleted-upstream', 'login': {'password': 'old-pw'}},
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
    obj['id'] = f"folder-created-{{len(st['remote_folders']) + 1}}"
    st['remote_folders'].append(copy.deepcopy(obj))
    st['local_folders'].append(copy.deepcopy(obj))
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = f"item-{{len(st['remote_items']) + 1}}"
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
            agent_id='data', agent_name='Data', scopes=['*'], peer_uid=os.geteuid()
        )['token']
        harness.service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())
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
        st['remote_items'] = [x for x in st['remote_items'] if x.get('id') != 'del-1']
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
        'items': [{'id': 'seed-1', 'type': 1, 'name': 'seed', 'login': {'password': 'pw'}}],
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
        time.sleep(2.0)
        sys.exit(0)
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = f"folder-{{len(st['folders']) + 1}}"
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
    obj['id'] = f"item-{{len(st['items']) + 1}}"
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

    # 1b. Round 2 I2: Post-command after_bw repair on `bw create folder` ALSO never replays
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
        adapter._run_bw(['sync', '--nointeraction'], timeout=0.15, session=adapter._session)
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
        agent_id='data', agent_name='Data', scopes=['*'], peer_uid=os.geteuid()
    )['token']
    service.admin_set_role(agent_id='data', role='read-write', peer_uid=os.geteuid())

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
