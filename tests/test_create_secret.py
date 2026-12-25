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
    adapter._agent_folder_id = None
    adapter._sync_ok = False
    adapter._sync_timed_out = False
    adapter._last_sync_started_at = None
    adapter._last_sync_completed_at = None
    adapter._acquire_profile_flock = lambda **kw: 1
    adapter._release_profile_flock = lambda fd: None
    adapter._ensure_session_locked = lambda deadline: None
    adapter._invalidate_health_cache = lambda: None
    calls = []
    def fake_sync(deadline):
        calls.append(('sync',))
        adapter._index = None
        adapter._index_built_at = None
        adapter._agent_folder_id = None
        adapter._sync_ok = True
        adapter._last_sync_started_at = adapter._clock.monotonic()
        adapter._last_sync_completed_at = adapter._clock.monotonic()
    adapter._sync_locked = fake_sync
    def run(args, *, timeout, session, input_bytes=None):
        calls.append((tuple(args), input_bytes))
        if args[:2] == ['list', 'items']:
            return 0, b'[]', b''
        if args[:2] == ['list', 'folders']:
            return 0, b'[]', b''
        if args[:2] == ['create', 'folder']:
            assert json.loads(base64.b64decode(input_bytes)) == {'name': 'agent-created'}
            return 0, b'{"id":"folder-id"}', b''
        if args[:2] == ['create', 'item']:
            payload = json.loads(base64.b64decode(input_bytes))
            assert payload['folderId'] == 'folder-id'
            return 0, b'{"id":"item-1"}', b''
        raise AssertionError(args)
    adapter._run_bw = run
    adapter.create_item({'name': 'x', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert sum(c[0] == 'sync' for c in calls) == 1
    assert sum(c[0] == ('encode',) for c in calls) == 0
    assert adapter._index is None
    # Second create within the same sync window reuses the cached folder ID,
    # whereas a fresh sync invalidates _agent_folder_id.
    calls.clear()
    adapter.create_item({'name': 'y', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert not any(c[0][:2] in (('list', 'folders'), ('create', 'folder')) for c in calls)
    adapter._clock.advance(61.0)
    calls.clear()
    adapter.create_item({'name': 'z', 'type': 1, 'login': {'password': 'secret'}}, timeout_seconds=20)
    assert any(c[0][:2] == ('list', 'folders') for c in calls)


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


def test_warm_enterprise_create_spawns_only_create_item_and_heals_deleted_folder(harness):
    from dataclasses import replace
    from garak.vault import BitwardenCLIAdapter

    root = harness.home_dir.parent
    script = root / 'bw-enterprise-create'
    state = root / 'enterprise-vault.json'
    calls = root / 'enterprise-calls.jsonl'
    state.write_text(json.dumps({
        'items': [{'id': 'seed-1', 'type': 1, 'name': 'seed/login', 'login': {'password': 'seed-pw'}}],
        'folders': [{'id': 'folder-orig', 'name': 'agent-created'}],
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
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
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(state[a[1]]))
elif a[0] == 'get':
    matches = [it for it in state['items'] if it['id'] == a[2]]
    if not matches:
        sys.stderr.write('Not found\\n')
        sys.exit(1)
    print(json.dumps(matches[0]))
elif a[0] == 'create':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    if a[1] == 'folder':
        obj['id'] = 'folder-recreated'
        state['folders'].append(obj)
    else:
        valid_folders = {{f['id'] for f in state['folders']}}
        if obj.get('folderId') not in valid_folders:
            sys.stderr.write('Folder does not exist.\\n')
            sys.exit(1)
        obj['id'] = f"item-{{len(state['items']) + 1}}"
        state['items'].append(obj)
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

        # Warm session + sync via fetch, warm folder cache via create (which drops _index),
        # and warm _index via a read before the single-subprocess create assertion.
        st, _, fetched = harness.http_request(
            'POST', '/v1/secrets/fetch', body=json.dumps({'name': 'seed/login'}).encode(), headers=headers
        )
        assert st == 200 and fetched['value'] == 'seed-pw'
        st, _, _ = harness.http_request(
            'POST',
            '/v1/secrets/create',
            body=json.dumps({'name': 'warmup-note', 'type': 'secure_note', 'notes': 'KEY=warmup'}).encode(),
            headers=headers,
        )
        assert st == 201
        assert adapter._index is None
        st, _, fetched = harness.http_request(
            'POST', '/v1/secrets/fetch', body=json.dumps({'name': 'seed/login'}).encode(), headers=headers
        )
        assert st == 200 and fetched['value'] == 'seed-pw'
        assert adapter._index is not None
        calls.write_text('')

        # Warm Enterprise create: spawns ONLY `bw create item --nointeraction` (1 subprocess!),
        # and drops _index afterwards so post-create reads never trust an unverified in-place entry.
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
        assert recorded == [['create', 'item', '--nointeraction']]

        # Immediate fetch rebuilds the warm index cleanly from live items (list + get, 0 syncs).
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

        # Duplicate detection hits the freshly rebuilt warm index in-memory with 0 subprocesses.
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
        assert calls.read_text() == ''

        # If the cached agent-created folder is deleted upstream, a definitive
        # missing-folder rejection refreshes state (`sync` + `list items` + `list folders`)
        # and self-heals once.
        db = json.loads(state.read_text())
        db['folders'] = []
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
            ['create', 'item'],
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


def test_blocker1_no_replay_on_ambiguous_error_and_missing_folder_rechecks_uniqueness(short_home):
    """BLOCKER 1 + IMPORTANT 1 + IMPORTANT 4:
    - Never replay bw create item on ambiguous non-session errors; drop _agent_folder_id,
      _index, and _sync_ok.
    - Only heal folder on definitive missing-folder rejection, after refreshing sync and
      rechecking both item-name uniqueness and folder uniqueness.
    """
    from garak.config import ListenerAddress
    from garak.errors import VaultUnavailableError
    from garak.master import FakeMasterProvider
    from garak.vault import BitwardenCLIAdapter, FieldSelector

    root = short_home.parent
    script = root / 'bw-b1'
    state = root / 'b1-state.json'
    calls = root / 'b1-calls.jsonl'
    state.write_text(json.dumps({
        'items': [{'id': 'seed-1', 'type': 1, 'name': 'seed', 'login': {'password': 'pw'}}],
        'folders': [{'id': 'folder-1', 'name': 'agent-created'}],
        'mode': 'ok',
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys, time
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
with open({str(calls)!r}, 'a') as f:
    f.write(json.dumps(a) + "\\n")
if a[0] == 'status':
    print(json.dumps({{'serverUrl': 'https://127.0.0.1:8443', 'userEmail': 'fixture@example.invalid', 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-b1')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x['id'] == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = 'folder-2'
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    mode = st.get('mode', 'ok')
    if mode == 'ambiguous_after_commit':
        # Simulate HTTP 502 / connection reset AFTER upstream already committed!
        obj['id'] = f"committed-{{len(st['items']) + 1}}"
        st['items'].append(obj)
        st['mode'] = 'ok'
        json.dump(st, open(state_path, 'w'))
        sys.stderr.write('HTTP 502 Bad Gateway\\n')
        sys.exit(1)
    if mode == 'timeout_after_commit':
        obj['id'] = f"timedout-{{len(st['items']) + 1}}"
        st['items'].append(obj)
        st['mode'] = 'ok'
        json.dump(st, open(state_path, 'w'))
        time.sleep(2.0)
        sys.exit(0)
    valid_folders = {{f['id'] for f in st['folders']}}
    if obj.get('folderId') not in valid_folders:
        sys.stderr.write('Folder does not exist.\\n')
        sys.exit(1)
    obj['id'] = f"item-{{len(st['items']) + 1}}"
    st['items'].append(obj)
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
        vault_account='fixture@example.invalid',
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(cfg, FakeMasterProvider(master='m'), clock=clock)

    # Warm session, folder cache, and index.
    adapter.create_item({'name': 'warm-1', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
    assert adapter._agent_folder_id == 'folder-1'
    assert adapter._index is not None

    # 1. Ambiguous non-session failure: NEVER replays bw create item, invalidates _agent_folder_id, _index, and _sync_ok.
    st = json.loads(state.read_text())
    st['mode'] = 'ambiguous_after_commit'
    state.write_text(json.dumps(st))
    calls.write_text('')
    with pytest.raises(VaultUnavailableError, match='create_operation_failed'):
        adapter.create_item({'name': 'once-only', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    logged = [json.loads(x) for x in calls.read_text().splitlines()]
    assert logged == [['create', 'item', '--nointeraction']]
    assert adapter._agent_folder_id is None
    assert adapter._index is None
    assert adapter._sync_ok is False
    assert sum(it['name'] == 'once-only' for it in json.loads(state.read_text())['items']) == 1

    # Because _sync_ok is False, a caller retry reconciles upstream via sync + list and rejects with 409 duplicate!
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'ONCE-ONLY', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)

    # 2. IMPORTANT 1: bw_timeout during bw create item also drops _index, _agent_folder_id, and _sync_ok.
    adapter.create_item({'name': 're-warm', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
    assert adapter._agent_folder_id == 'folder-1' and adapter._index is not None and adapter._sync_ok is True
    st = json.loads(state.read_text())
    st['mode'] = 'timeout_after_commit'
    state.write_text(json.dumps(st))
    with pytest.raises(VaultUnavailableError, match='bw_timeout'):
        adapter.create_item({'name': 'timed-out-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=0.15)
    assert adapter._agent_folder_id is None
    assert adapter._index is None
    assert adapter._sync_ok is False
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'timed-out-item', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert sum(it['name'] == 'timed-out-item' for it in json.loads(state.read_text())['items']) == 1

    # 3. Missing-folder refresh rechecks item-name uniqueness (upstream duplicate -> FileExistsError, no second create!).
    adapter.create_item({'name': 're-warm-2', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
    st = json.loads(state.read_text())
    st['folders'] = []
    st['items'].append({'id': 'ext-race', 'type': 1, 'name': 'Raced-Name', 'login': {'password': 'ext'}})
    state.write_text(json.dumps(st))
    calls.write_text('')
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'raced-name', 'type': 1, 'login': {'password': 'ours'}}, timeout_seconds=30.0)
    logged_race = [json.loads(x)[:2] for x in calls.read_text().splitlines()]
    assert logged_race == [['create', 'item'], ['sync', '--nointeraction'], ['list', 'items']]

    # 4. Missing-folder refresh rechecks folder uniqueness (>1 agent-created folders -> ambiguous_folder fail-closed).
    st = json.loads(state.read_text())
    st['folders'] = [{'id': 'f-a', 'name': 'agent-created'}, {'id': 'f-b', 'name': 'agent-created'}]
    state.write_text(json.dumps(st))
    adapter._agent_folder_id = 'deleted-folder-id'
    with pytest.raises(VaultUnavailableError, match='ambiguous_folder'):
        adapter.create_item({'name': 'unique-after-ambig', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert adapter._agent_folder_id is None


def test_blocker2_and_important7_index_invalidation_collision_fail_closed_and_idless_items(short_home):
    """BLOCKER 2 + IMPORTANT 4 + IMPORTANT 7:
    - _sync_locked invalidates _index and _agent_folder_id.
    - create_item invalidates _index (never appends a single UUID in-place hiding a same-name collision).
    - Ambiguous reads after create or sync fail closed with AmbiguousMatchError.
    - Live rows with missing/empty id still block duplicate create_item (both unindexed and indexed).
    """
    from garak.config import ListenerAddress
    from garak.errors import AmbiguousMatchError
    from garak.master import FakeMasterProvider
    from garak.vault import BitwardenCLIAdapter, FieldSelector

    root = short_home.parent
    script = root / 'bw-b2'
    state = root / 'b2-state.json'
    state.write_text(json.dumps({
        'items': [
            {'id': 'seed-1', 'type': 1, 'name': 'seed', 'login': {'password': 'pw-1'}},
            {'type': 1, 'name': 'Missing-ID-Item', 'login': {'password': 'pw-noid'}},
            {'id': '', 'type': 2, 'name': 'Empty-ID-Note', 'notes': 'K=V'},
            {'id': '', 'type': 1, 'name': 'Trashed-Empty-ID', 'deletedDate': '2026-01-01'},
        ],
        'folders': [{'id': 'folder-1', 'name': 'agent-created'}],
    }))
    script.write_text(f'''#!/usr/bin/env python3
import base64, json, sys
state_path = {str(state)!r}
st = json.load(open(state_path))
a = sys.argv[1:]
if a[0] == 'status':
    print(json.dumps({{'serverUrl': 'https://127.0.0.1:8443', 'userEmail': 'fixture@example.invalid', 'status': 'locked'}}))
elif a[0] == 'unlock':
    print('sess-b2')
elif a[0] == 'sync':
    print('Synced')
elif a[0] == 'list':
    print(json.dumps(st[a[1]]))
elif a[0] == 'get':
    print(json.dumps([x for x in st['items'] if x.get('id') == a[2]][0]))
elif a[0] == 'create' and a[1] == 'folder':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = f"folder-{{len(st['folders']) + 1}}"
    st['folders'].append(obj)
    json.dump(st, open(state_path, 'w'))
    print(json.dumps(obj))
elif a[0] == 'create' and a[1] == 'item':
    obj = json.loads(base64.b64decode(sys.stdin.buffer.read()))
    obj['id'] = f"item-{{len(st['items']) + 1}}"
    st['items'].append(obj)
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
        vault_account='fixture@example.invalid',
        fetch_sync_max_age_seconds=300.0,
        item_index_ttl_seconds=600.0,
        min_free_disk_bytes=0,
    )
    adapter = BitwardenCLIAdapter(cfg, FakeMasterProvider(master='m'), clock=clock)

    # IMPORTANT 7 (before index exists, via _list_live_names_locked): id-less live items block duplicates, trashed does not.
    adapter._config = GarakConfig(
        home_dir=short_home,
        listeners=(ListenerAddress('127.0.0.1', 18110),),
        allowed_peers=frozenset({'127.0.0.1'}),
        bw_binary=str(script),
        vault_ca_cert=None,
        vault_account='fixture@example.invalid',
        min_free_disk_bytes=0,
    )
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': '  missing-id-item ', 'type': 1, 'login': {'password': 'x'}}, timeout_seconds=30.0)
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'EMPTY-ID-NOTE', 'type': 2, 'secureNote': {'type': 0}, 'notes': 'x'}, timeout_seconds=30.0)
    adapter.create_item({'name': 'Trashed-Empty-ID', 'type': 1, 'login': {'password': 'ok'}}, timeout_seconds=30.0)

    # Switch back to warm index config and populate _index via fetch_field.
    adapter._config = cfg
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw-1'
    assert adapter._index is not None

    # IMPORTANT 7 (via warm _index): id-less live items are retained in _index for duplicate conflict detection!
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'missing-id-item', 'type': 1, 'login': {'password': 'x'}}, timeout_seconds=30.0)
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'empty-id-note', 'type': 2, 'secureNote': {'type': 0}, 'notes': 'x'}, timeout_seconds=30.0)

    # BLOCKER 2: External actor adds 'collide' during sync window (not in warm _index);
    # Garak creates 'collide' and drops _index = None so the next fetch fails closed with AmbiguousMatchError!
    st = json.loads(state.read_text())
    st['items'].append({'id': 'ext-collide', 'type': 1, 'name': 'collide', 'login': {'password': 'ext-pw'}})
    state.write_text(json.dumps(st))
    adapter.create_item({'name': 'collide', 'type': 1, 'login': {'password': 'our-pw'}}, timeout_seconds=30.0)
    assert adapter._index is None
    with pytest.raises(AmbiguousMatchError):
        adapter.fetch_field('collide', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)

    # BLOCKER 2 + IMPORTANT 4: _sync_locked clears both _index and _agent_folder_id;
    # if 'agent-created' was renamed upstream before sync, post-sync create does NOT write to the renamed folder!
    assert adapter._agent_folder_id == 'folder-1'
    assert adapter._index is not None
    st = json.loads(state.read_text())
    st['folders'][0]['name'] = 'renamed-away'
    st['items'].append({'id': 'synced-dup', 'type': 1, 'name': 'synced-item', 'login': {'password': 'p'}})
    st['items'].append({'id': 'seed-2', 'type': 1, 'name': 'seed', 'login': {'password': 'pw-2'}})
    state.write_text(json.dumps(st))
    clock.advance(301.0)  # expire fetch_sync_max_age_seconds to trigger _sync_locked
    with pytest.raises(FileExistsError):
        adapter.create_item({'name': 'SYNCED-ITEM', 'type': 1, 'login': {'password': 'p2'}}, timeout_seconds=30.0)
    assert adapter._agent_folder_id is None
    with pytest.raises(AmbiguousMatchError):
        adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536)
    adapter.create_item({'name': 'fresh-folder-item', 'type': 1, 'login': {'password': 'p3'}}, timeout_seconds=30.0)
    saved = json.loads(state.read_text())
    created_entry = next(x for x in saved['items'] if x.get('name') == 'fresh-folder-item')
    new_folder = next(f for f in saved['folders'] if f['name'] == 'agent-created')
    assert created_entry['folderId'] == new_folder['id'] != 'folder-1'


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

    # Warm session, folder cache, and index.
    adapter.create_item({'name': 'warm', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    assert adapter._session == 'sess-b3' and adapter._sync_ok is True and adapter._agent_folder_id == 'folder-1'

    # 1. BLOCKER 3: Post-command after_bw repair on bw create item raises VaultLockedError,
    # NEVER replays bw create item, and NEVER claims 201 ownership!
    st = json.loads(state.read_text())
    st['corrupt_on_create'] = True
    state.write_text(json.dumps(st))
    calls.write_text('')
    with pytest.raises(VaultLockedError):
        adapter.create_item({'name': 'no-replay', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    logged = [json.loads(x) for x in calls.read_text().splitlines()]
    assert logged == [['create', 'item', '--nointeraction']]
    assert adapter._session is None
    assert adapter._sync_ok is False
    assert adapter._index is None
    assert adapter._agent_folder_id is None
    assert sum(it['name'] == 'no-replay' for it in json.loads(state.read_text())['items']) == 1
    assert json.loads((profile_dir / 'data.json').read_bytes()) == good_doc  # LKG restored!

    # Re-warm adapter for IMPORTANT 2 check.
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    adapter.create_item({'name': 'warm-2', 'type': 1, 'login': {'password': 'p'}}, timeout_seconds=30.0)
    assert adapter.fetch_field('seed', FieldSelector('password'), arrival_monotonic=clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
    assert adapter._session == 'sess-b3' and adapter._sync_ok is True and adapter._index is not None and adapter._agent_folder_id == 'folder-1'

    # 2. IMPORTANT 2: TimeoutExpired + corrupt data.json in _run_bw gives profile damage precedence
    # over bw_timeout, dropping session, _sync_ok = False, _index = None, and _agent_folder_id = None.
    st = json.loads(state.read_text())
    st['corrupt_and_timeout_on_sync'] = True
    state.write_text(json.dumps(st))
    with pytest.raises(VaultLockedError, match='profile_repaired'):
        adapter._run_bw(['sync', '--nointeraction'], timeout=0.15, session=adapter._session)
    assert adapter._session is None
    assert adapter._sync_ok is False
    assert adapter._index is None
    assert adapter._agent_folder_id is None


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

        # Warm session + index + folder cache so create's very first _spawn_bw would be `bw create item`.
        from garak.vault import FieldSelector
        assert adapter.fetch_field('rename-me', FieldSelector('password'), arrival_monotonic=harness.clock.monotonic(), timeout_seconds=30.0, max_value_bytes=65536) == 'pw'
        adapter._agent_folder_id = 'folder-1'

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
        adapter._agent_folder_id = 'folder-1'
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
