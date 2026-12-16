#!/usr/bin/env python3
"""Unprivileged loopback storage peer for the two-VM experiment.

The frozen experiment module imports the privileged native launcher at module
scope. The peer needs only three definitions. It hashes the three complete
original files before compiling their unchanged AST definitions, in dependency
order, with only the standard-library names needed by those definitions.
Control is newline-delimited JSON on SSH stdin/stdout. HTTP stays on loopback.
"""
import argparse
import ast
from contextlib import closing
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import threading
from types import SimpleNamespace
from typing import Any


SOURCES = {
    'flowfence/policy.py': ('canonical', ast.FunctionDef, '77b9590b6a469672ac5c72fc5ca6af284e1c081b022797371eb517c0da029351'),
    'services/idempotent_storage.py': ('receipt_signature', ast.FunctionDef, '7ba12301ee5899bb48f06f7b2db44915a082ca107b6cf3ac19b9302d9cee1484'),
    'experiments/idempotent_store_round.py': ('Store', ast.ClassDef, '72033399ea0d46081f3ae500db7a25a0fcb828a3b269cbb670d74304ac6e4443'),
}
MODES = ('acknowledged', 'reply-lost', 'unavailable-lookup')


def frozen_store(source):
    namespace = {
        '__name__': 'pactspan_frozen_store',
        '__builtins__': {'__build_class__': __build_class__, 'bytes': bytes, 'int': int, 'len': len, 'str': str},
        'Any': Any, 'json': json, 'hmac': hmac, 'hashlib': hashlib, 're': re, 'closing': closing,
        'BaseHTTPRequestHandler': BaseHTTPRequestHandler, 'sqlite3': sqlite3,
    }
    checked = {}
    for rel, (name, kind, expected) in SOURCES.items():
        raw = (source/rel).read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            raise ValueError(f'Frozen source digest differs for {rel}')
        tree = ast.parse(raw, filename=rel)
        definition, = [node for node in tree.body if isinstance(node, kind) and node.name == name]
        unit = ast.Module(body=[definition], type_ignores=[])
        exec(compile(unit, rel, 'exec'), namespace)
        checked[rel] = actual
    return namespace['Store'], checked


class LoopbackServer(ThreadingHTTPServer):
    """Allow concurrent handlers but switch experiment modes between requests."""

    daemon_threads = False

    def __init__(self, handler, db, config):
        self.db = db
        self.config = config
        self.mode = SimpleNamespace(value=None)
        self.active = 0
        self.condition = threading.Condition()
        super().__init__(('127.0.0.1', 0), handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address

    def handle_error(self, request, client_address):
        # The experiment records outcomes in SQLite and at the calling endpoint.
        # Never echo request headers or a credential to the SSH diagnostic log.
        print('HTTP handler ended with an error', file=sys.stderr, flush=True)

    def finish_request(self, request, client_address):
        with self.condition:
            self.active += 1
        try:
            super().finish_request(request, client_address)
        finally:
            with self.condition:
                self.active -= 1
                self.condition.notify_all()

    def set_mode(self, value):
        with self.condition:
            self.condition.wait_for(lambda: self.active == 0)
            self.mode.value = value


def new_database(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db, db:
        if db.execute('PRAGMA synchronous').fetchone()[0] < 2:
            raise RuntimeError('SQLite connections require FULL durability by default')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE receipts(id TEXT PRIMARY KEY, record TEXT NOT NULL, object BLOB NOT NULL)')
        db.execute('CREATE TABLE events(method TEXT NOT NULL,id TEXT NOT NULL)')
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def message():
    line = sys.stdin.buffer.readline(16385)
    if not line:
        return None
    if len(line) > 16384 or not line.endswith(b'\n'):
        raise ValueError('Invalid control line')
    try:
        value = json.loads(line)
    except (ValueError, UnicodeError):
        raise ValueError('Invalid JSON control line') from None
    if not isinstance(value, dict):
        raise ValueError('Control message must be a JSON object')
    return value


def send(**fields):
    print(json.dumps(fields, sort_keys=True, separators=(',', ':')), flush=True)


def run(source, db):
    if os.geteuid() == 0:
        raise PermissionError('Run the storage peer as the unprivileged VM user')
    handler, fingerprints = frozen_store(source)
    initial = message()
    if initial is None:
        return
    if set(initial) != {'config'} or not isinstance(initial['config'], dict):
        raise ValueError('Expected initial config')
    config = initial['config']
    fields = {'identity', 'account', 'write_token', 'read_token', 'receipt_key'}
    if set(config) != fields or not all(isinstance(config[k], str) and config[k] for k in fields):
        raise ValueError('Missing or invalid storage configuration field')
    if config['read_token'] == config['write_token'] or not re.fullmatch(r'[a-fA-F0-9]{64}', config['receipt_key']):
        raise ValueError('Use separate authentication roles and a 32-byte receipt key')

    new_database(db)
    with LoopbackServer(handler, db, config) as server:
        thread = None
        try:
            send(event='ready', remote_port=server.server_port, kernel=os.uname().release,
                 boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                 sources_sha256=fingerprints, peer_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
            while True:
                command = message()
                if command is None or (set(command) == {'stop'} and command['stop'] is True):
                    break
                if set(command) != {'mode'} or command['mode'] not in MODES:
                    raise ValueError('Unexpected control message')
                server.set_mode(command['mode'])
                if thread is None:
                    thread = threading.Thread(target=server.serve_forever)
                    thread.start()
                send(event='serving', mode=command['mode'])
        finally:
            if thread is not None:
                server.shutdown()
                thread.join()
    with db.open('rb') as stream:
        database_sha256 = hashlib.file_digest(stream, 'sha256').hexdigest()
    send(event='stopped', database_sha256=database_sha256, database_bytes=db.stat().st_size)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--db', type=Path, required=True)
    args = parser.parse_args()
    run(args.source, args.db)
