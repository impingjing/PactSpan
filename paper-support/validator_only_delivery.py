"""Publish an ordinary host worker's sealed artifact, optionally after the frozen business check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time


def deliver(arm, candidate, instance, witness_file, target, reader_gid, deadline_ns):
    from flowfence.policy import PolicyDenied
    from services.contracts import validate

    if arm not in ('host', 'validator'):
        raise ValueError('unknown delivery arm')
    attempt = dict(begin_ns=time.monotonic_ns(), witness_read='unused')
    if attempt['begin_ns'] >= deadline_ns:
        raise TimeoutError('original delivery window ended')
    if arm == 'validator':
        inputs = {k:v.encode() for k,v in instance['inputs'].items()}
        receipts = []
        if instance['application'] == 'configuration':
            try:
                receipts = json.loads(witness_file.read_bytes())
                attempt['witness_read'] = 'available'
            except FileNotFoundError:
                attempt['witness_read'] = 'unavailable'
        attempt['check_begin_ns'] = time.monotonic_ns()
        try:
            validation = validate(instance['application'], candidate, inputs, instance['policy'], receipts)
        except PolicyDenied as exc:
            attempt.update(check_end_ns=time.monotonic_ns(), disposition='withheld', reason=str(exc))
            return attempt
        attempt.update(check_end_ns=time.monotonic_ns(), validation=validation)
    if time.monotonic_ns() >= deadline_ns:
        raise TimeoutError('original delivery window ended during validation')
    # Both arms expose one complete, read-only file to the same recipient group.
    fd, temp = tempfile.mkstemp(dir=target.parent/'.pending')
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(candidate)
            stream.flush()
            os.fchown(stream.fileno(), -1, reader_gid)
            os.fchmod(stream.fileno(), 0o440)
            os.fsync(stream.fileno())
        if time.monotonic_ns() >= deadline_ns:
            raise TimeoutError('original delivery window ended before publication')
        os.link(temp, target)
        directory = os.open(target.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temp)
    attempt.update(disposition='published', published_ns=time.monotonic_ns())
    return attempt


def receive(source, output):
    opened = time.monotonic_ns()
    try:
        data = source.read_bytes()
        status = 'read'
    except FileNotFoundError:
        data, status = b'', 'absent'
    with output.open('xb') as stream:
        stream.write(data)
    return dict(status=status,uid=os.getuid(),gid=os.getgid(),source=source.name,begin_ns=opened,
                end_ns=time.monotonic_ns(),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Read the release path as the enrolled recipient.')
    parser.add_argument('source',type=Path)
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    json.dump(receive(args.source, args.output), sys.stdout)
