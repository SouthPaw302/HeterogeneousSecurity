"""Fail-closed, single-recipient age PQ artifact wrapper. No custom cryptography.

The caller supplies an authenticated receipt and a separately provisioned key.
Storage roots and installed executables must be operator-controlled. No cloud
access, signing, identity generation, deletion, or automatic recovery here.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

SCHEMA = 'hs.storage.age-pq.v1'
VERSION = 'v1.4.0'
ALGORITHM = 'mlkem768x25519'
CHUNK = 1024 * 1024

class VaultError(ValueError):
    pass


def _require(condition, reason):
    if not condition:
        raise VaultError(reason)


def _path(path):
    path = Path(path)
    _require('..' not in path.parts, 'parent_traversal')
    path = path.absolute()
    for component in reversed((path, *path.parents)):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        _require(not stat.S_ISLNK(info.st_mode) and not
                 (getattr(info, 'st_file_attributes', 0) &
                  getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)),
                 'linked_path')
    return path


def _source(path):
    path = _path(path)
    _require(path.is_file(), 'regular_file_required')
    return path


@contextmanager
def _open_regular(path):
    """Hold a regular-file descriptor; static ancestors must be trusted."""
    p=_source(path)
    flags=os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0) | getattr(os,"O_BINARY",0)
    fd=os.open(p,flags)
    with os.fdopen(fd,"rb") as f:
        _require(stat.S_ISREG(os.fstat(f.fileno()).st_mode),"regular_file_required")
        yield f


def _destination(path):
    path = _path(path)
    _require(path.parent.is_dir() and not path.exists(), 'fresh_destination_required')
    return path


@contextmanager
def _stage(parent):
    fd, name = tempfile.mkstemp(prefix='.hs-stage-', dir=parent)
    os.close(fd)
    path = Path(name)
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


def _digest(path):
    sha = hashlib.sha256()
    size = 0
    with _open_regular(path) as f:
        for chunk in iter(lambda:f.read(CHUNK), b''):
            sha.update(chunk); size += len(chunk)
    return sha.hexdigest(), size


def _rename_noreplace(stage, destination):
    """Use the kernel's atomic no-replace rename (Android 11+ / Linux).

    No copy, check-then-rename, chmod workaround or overwrite fallback.
    The source remains staged if the primitive fails. As elsewhere in this
    module, directories are chosen and controlled by the local operator.
    """
    import ctypes
    import sys
    _require(sys.platform in ("linux", "android") or hasattr(sys, "getandroidapilevel"),
             "atomic_publish_unqualified_platform")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, OSError) as exc:
        raise VaultError("atomic_noreplace_unavailable") from exc
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                          ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    source, dest = Path(stage), Path(destination)
    oldname, newname = os.fsencode(source.name), os.fsencode(dest.name)
    _require(b"\0" not in oldname and b"\0" not in newname, "invalid_publish_name")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    oldfd = os.open(source.parent, flags)
    try:
        newfd = os.open(dest.parent, flags)
        try:
            # Linux and Bionic RENAME_NOREPLACE = 1. No userspace existence race.
            if renameat2(oldfd, oldname, newfd, newname, 1):
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error))
        finally:
            os.close(newfd)
    finally:
        os.close(oldfd)


def _publish(stage, destination):
    # Both hardlink and renameat2(NOREPLACE) publish atomically without replacing
    # an existing object. Stage is private, same filesystem. Android's Python
    # omits os.link; never fall back to ordinary rename or copy.
    with stage.open('rb') as f:
        os.fsync(f.fileno())
    link = getattr(os, "link", None)
    if link is None:
        _rename_noreplace(stage, destination)
    else:
        link(stage, destination)


def _recipient(value):
    _require(isinstance(value, str) and re.fullmatch(r'age1pq1[a-z0-9]{1,4096}',value),
             'single_native_hybrid_recipient_required')
    return value


def _receipt(path):
    digest, size = _digest(path)
    return {'schema':SCHEMA,'algorithm':ALGORITHM,
            'ciphertext_sha256':digest,'ciphertext_bytes':size}


def _check_receipt(value):
    _require(type(value) is dict and set(value)=={'schema','algorithm','ciphertext_sha256','ciphertext_bytes'}
             and value['schema']==SCHEMA and value['algorithm']==ALGORITHM
             and isinstance(value['ciphertext_sha256'],str)
             and re.fullmatch('[0-9a-f]{64}',value['ciphertext_sha256']) is not None
             and type(value['ciphertext_bytes']) is int and value['ciphertext_bytes']>0,
             'invalid_receipt')


MAX_JSON_BYTES = 16384

def _strict_pairs(rows):
    out = {}
    for key, value in rows:
        _require(key not in out, "duplicate_json_member")
        out[key] = value
    return out

def _bad_number(_):
    raise VaultError("invalid_json_number")

def parse_json(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_JSON_BYTES, "json_budget")
    try:
        value=json.loads(raw.decode("ascii"), object_pairs_hook=_strict_pairs,
                         parse_float=_bad_number, parse_constant=_bad_number)
    except RecursionError as exc:
        raise VaultError("json_depth") from exc
    pending=[(value,0)]
    while pending:
        node,depth=pending.pop()
        _require(depth<=8,"json_depth")
        if type(node) is dict: pending.extend((v,depth+1) for v in node.values())
        elif type(node) is list: pending.extend((v,depth+1) for v in node)
    return value

def read_json(path):
    with _open_regular(path) as f:
        return parse_json(f.read(MAX_JSON_BYTES + 1))

class AgeVault:
    def __init__(self, bin_dir, *, timeout=1800):
        self.timeout=timeout
        base=_path(bin_dir)
        self.tools={name:_source(base/(name+('.exe' if os.name=='nt' else '')))
                    for name in ('age','age-inspect','age-keygen')}
        for name in self.tools:
            version=self._call(name,['--version']).stdout.decode('ascii').strip()
            _require(version==VERSION,'age_version_mismatch')

    def _call(self, name, args, *, stdin=None, stdout=subprocess.PIPE):
        try:
            p=subprocess.run([str(self.tools[name]), *map(str,args)],
                             stdin=stdin or subprocess.DEVNULL, stdout=stdout,
                             stderr=subprocess.DEVNULL, check=False, timeout=self.timeout)
        except (OSError,subprocess.TimeoutExpired) as e:
            raise VaultError(name+'_unavailable') from e
        _require(p.returncode==0,name+'_failed')
        return p

    def inspect(self, ciphertext):
        """Inspect framing and algorithm metadata, not authenticated payload integrity."""
        path=_source(ciphertext)
        try:
            with _open_regular(path) as source:
                result=json.loads(self._call('age-inspect',['--json'],stdin=source).stdout)
        except (ValueError,UnicodeError) as e:
            raise VaultError('invalid_age_metadata') from e
        _require(type(result) is dict and result.get('version')=='age-encryption.org/v1'
                 and result.get('postquantum')=='yes' and result.get('armor') is False
                 and result.get('stanza_types')==[ALGORITHM],'not_single_native_hybrid_ciphertext')
        return result

    def _identity_details(self, identity):
        path=_source(identity)
        _require(path.stat().st_size<=16384,'identity_size')
        if os.name=='posix':
            _require((path.stat().st_mode & 0o077)==0,'identity_permissions')
        # Prevent age plugin execution or accidental classic/downgraded key.
        try:
            rows=[line.strip() for line in path.read_text(encoding='ascii').splitlines()
                  if line.strip() and not line.lstrip().startswith('#')]
        except UnicodeError as e:
            raise VaultError('identity_encoding') from e
        _require(len(rows)==1 and re.fullmatch(r'AGE-SECRET-KEY-PQ-1[A-Z0-9]+',rows[0]),
                 'single_native_hybrid_identity_required')
        output=self._call('age-keygen',['-y',path]).stdout.decode('ascii').strip()
        _recipient(output)
        return path, output

    def _identity(self, identity):
        return self._identity_details(identity)[0]

    def seal(self, source, destination, recipient):
        """Encrypt one regular file to a new opaque destination; return ciphertext receipt."""
        src=_source(source); dst=_destination(destination); recipient=_recipient(recipient)
        with _stage(dst.parent) as stage:
            with _open_regular(src) as input_file, stage.open('wb') as output:
                self._call('age',['-r',recipient],stdin=input_file,stdout=output)
                output.flush(); os.fsync(output.fileno())
            self.inspect(stage)
            receipt=_receipt(stage)
            _publish(stage,dst)
        return receipt

    def restore(self, ciphertext, destination, identity, receipt, *, plaintext_sha256=None):
        """Verify trusted ciphertext receipt and decrypt, then publish only on full success."""
        _check_receipt(receipt)
        if plaintext_sha256 is not None:
            _require(isinstance(plaintext_sha256,str)
                     and re.fullmatch('[0-9a-f]{64}',plaintext_sha256),'invalid_plaintext_digest')
        src=_source(ciphertext); dst=_destination(destination); key=self._identity(identity)
        # Copy ciphertext to private stage while hashing. No check/use race on
        # the remote source, and partial input never reaches the public output.
        with _stage(dst.parent) as encrypted, _stage(dst.parent) as plain:
            sha=hashlib.sha256(); size=0
            with _open_regular(src) as f, encrypted.open('wb') as g:
                for chunk in iter(lambda:f.read(CHUNK), b''):
                    size+=len(chunk)
                    _require(size<=receipt['ciphertext_bytes'],'ciphertext_size_mismatch')
                    sha.update(chunk);g.write(chunk)
            _require(size==receipt['ciphertext_bytes'] and
                     sha.hexdigest()==receipt['ciphertext_sha256'],'ciphertext_receipt_mismatch')
            self.inspect(encrypted)
            with encrypted.open('rb') as f, plain.open('wb') as g:
                self._call('age',['-d','-i',key],stdin=f,stdout=g)
                g.flush();os.fsync(g.fileno())
            digest,length=_digest(plain)
            _require(plaintext_sha256 is None or digest==plaintext_sha256,'plaintext_digest_mismatch')
            _publish(plain,dst)
        # This plaintext metadata is private. Do not publish to remote service.
        return {'plaintext_sha256':digest,'plaintext_bytes':length}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bin-dir',required=True)
    parsers=ap.add_subparsers(dest='command',required=True)
    p=parsers.add_parser('seal');p.add_argument('source');p.add_argument('destination');p.add_argument('--recipient',required=True)
    p=parsers.add_parser('restore');p.add_argument('ciphertext');p.add_argument('destination');p.add_argument('--identity',required=True);p.add_argument('--receipt',required=True);p.add_argument('--plaintext-sha256')
    p=parsers.add_parser('inspect');p.add_argument('ciphertext')
    a=ap.parse_args()
    try:
        v=AgeVault(a.bin_dir)
        if a.command=='seal':
            result=v.seal(a.source,a.destination,a.recipient)
        elif a.command=='restore':
            result=v.restore(a.ciphertext,a.destination,a.identity,read_json(a.receipt),plaintext_sha256=a.plaintext_sha256)
        else: result=v.inspect(a.ciphertext)
        print(json.dumps(result,sort_keys=True))
    except (OSError,ValueError) as e:
        # Never include arbitrary subprocess errors, key, or private paths.
        ap.exit(1,'HS storage operation rejected\n')


if __name__=='__main__':
    main()
