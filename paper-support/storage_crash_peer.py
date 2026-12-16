"""Run the frozen HTTP store in successive processes on one enrolled loopback listener."""
import argparse
import hashlib
from http.server import HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace

from remote_storage_peer import frozen_store, message, new_database, send


def record(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def observation(db, listener):
    st = db.stat()
    return dict(pid=os.getpid(), uid=os.getuid(), ns=time.monotonic_ns(),
                db_dev=st.st_dev, db_inode=st.st_ino, listener_inode=os.fstat(listener).st_ino)


def serve(source, case, boundary, role, listener):
    dbfile = case/'store.sqlite'
    handler, _ = frozen_store(source)
    config = json.loads((case.parent/'config.json').read_bytes())

    class ObservedStore(handler):
        def parse_request(self):
            if not super().parse_request():
                return False
            with (case/'requests.jsonl').open('a') as log:
                key = self.headers.get('Idempotency-Key') if self.command == 'POST' else self.path.rsplit('/', 1)[-1]
                json.dump(dict(observation(dbfile, listener), method=self.command, key=key), log)
                log.write('\n')
                log.flush()
                os.fsync(log.fileno())
            return True

        def log_request(self, code='-', size='-'):
            record(case/'reply.json', dict(observation(dbfile, listener), method=self.command, code=int(code)))
            self.server.answered = True

    if role == 'writer':
        class BoundaryConnection(sqlite3.Connection):
            def __exit__(self, typ, value, trace):
                if typ is not None:
                    return super().__exit__(typ, value, trace)
                if not self.in_transaction:
                    raise RuntimeError('store did not enter a transaction')
                (key, fact, data), = self.execute('SELECT id,record,object FROM receipts')
                (method, event_key), = self.execute('SELECT method,id FROM events')
                if method != 'POST' or key != event_key:
                    raise RuntimeError('transaction did not include its keyed POST')
                if boundary == 'after':
                    super().__exit__(None, None, None)
                record(case/'transaction.json', dict(observation(dbfile, listener),
                       record=json.loads(fact)['record'], object_sha256=hashlib.sha256(data).hexdigest(),
                       object_bytes=len(data), in_transaction=self.in_transaction,
                       synchronous=self.execute('PRAGMA synchronous').fetchone()[0],
                       journal_mode=self.execute('PRAGMA journal_mode').fetchone()[0]))
                os._exit(81 if boundary == 'before' else 82)

        # Only the writer's SQLite context manager is instrumented. The fresh
        # reader imports the original handler and SQLite implementation anew.
        def connect(path):
            return sqlite3.connect(path, factory=BoundaryConnection)
        handler.do_POST.__globals__['sqlite3'] = SimpleNamespace(connect=connect)

    with HTTPServer(('127.0.0.1', 0), ObservedStore, bind_and_activate=False) as server:
        server.socket.close()
        server.socket = socket.socket(fileno=listener)
        server.config = config
        server.db = dbfile
        server.mode = SimpleNamespace(value='acknowledged')
        server.answered = False
        server.timeout = 1
        # SSH's forwarding readiness probe may connect and immediately close.
        while not server.answered:
            server.handle_request()


def supervise(source, directory):
    if os.geteuid() == 0:
        raise PermissionError('use the unprivileged storage VM account')
    config = message()['config']
    if set(config) != {'identity', 'account', 'read_token', 'write_token', 'receipt_key'}:
        raise ValueError('unexpected credential configuration')
    os.umask(0o077)
    record(directory/'config.json', config)
    _, sources = frozen_store(source)
    with socket.create_server(('127.0.0.1', 0)) as listener:
        fd = listener.fileno()
        send(event='ready', remote_port=listener.getsockname()[1], boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
             kernel=os.uname().release, uid=os.getuid(), listener_inode=os.fstat(fd).st_ino, sources=sources,
             supervisor_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
             helper_sha256=hashlib.sha256(Path(__file__).with_name('remote_storage_peer.py').read_bytes()).hexdigest())
        while (cmd := message()) is not None:
            if cmd == {'stop': True}:
                send(event='stopped')
                return
            key = cmd['case']
            pattern = r'(full|compact)-(native|mcp)-(before|after)'
            match = re.fullmatch(pattern, key)
            if not match or set(cmd) != {'case'}:
                raise ValueError('invalid case')
            case = directory/key
            case.mkdir()
            new_database(case/'store.sqlite')
            boundary = match[3]
            argv = [sys.executable, '-B', str(Path(__file__).resolve()), '--source', str(source),
                    '--directory', str(case), '--listener', str(fd), '--boundary', boundary]
            def child(role):
                return subprocess.Popen([*argv, '--role', role], pass_fds=(fd,), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL)
            with child('writer') as writer:
                send(event='armed', case=key)
                try:
                    rc = writer.wait(timeout=85)
                except subprocess.TimeoutExpired:
                    writer.kill()
                    raise
            reaped = time.monotonic_ns()
            if rc != (81 if boundary == 'before' else 82):
                raise RuntimeError('writer exited outside the registered transaction boundary')
            with child('reader') as reader:
                try:
                    reader_rc = reader.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    reader.kill()
                    raise
            if reader_rc:
                raise RuntimeError('receipt reader exited without answering')
            record(case/'processes.json', dict(case=key, writer=writer.pid, writer_exit=rc,
                   reaped_ns=reaped, reader=reader.pid, reader_exit=reader_rc, end_ns=time.monotonic_ns()))
            members = ('transaction.json', 'processes.json', 'requests.jsonl', 'reply.json', 'store.sqlite')
            send(event='finished', case=key,
                 files={name:hashlib.sha256((case/name).read_bytes()).hexdigest() for name in members})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--role', choices=['writer', 'reader'])
    parser.add_argument('--boundary', choices=['before', 'after'])
    parser.add_argument('--listener', type=int)
    args = parser.parse_args()
    if args.role:
        serve(args.source, args.directory, args.boundary, args.role, args.listener)
    else:
        supervise(args.source, args.directory)
