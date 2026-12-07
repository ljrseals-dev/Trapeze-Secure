#!/usr/bin/env python3
"""trapeze-vault: authenticated, chunked AES-256-GCM encryption for model weight files.

Design (see brute_genius_plan.md for why):
  * Per-file key = HKDF-SHA256(master, random 32-byte salt). A random salt per file means the
    deterministic chunk nonces below are never reused under one key.
  * Chunks (default 1 MiB) are each AES-256-GCM. AAD binds SHA-256(header) + chunk index + last-flag,
    so reordering, dropping, duplicating or truncating chunks, or editing the header, fails.
  * A key-commitment value in the header makes a wrong key fail loudly and closes the
    multi-key weakness of plain GCM.
  * Master key comes from: Shamir k-of-n shares (GF(256)), a hex keyfile, or a passphrase (scrypt).
  * Decrypt writes to a temp file and renames only after every chunk verifies.
Limits: protects files at rest and in transit. It cannot protect weights once decrypted in RAM/VRAM;
that needs confidential computing. Python does not guarantee key zeroization.

  vault.py keygen --n 3 --k 2 --out-dir keys/
  vault.py encrypt IN OUT --shares keys/share1.txt keys/share3.txt
  vault.py decrypt IN OUT --keyfile master.hex | --shares ... | --passphrase-env TZ_PASSPHRASE
  vault.py inspect FILE
"""
import argparse, hashlib, hmac, os, secrets, struct, sys, tempfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC, VERSION, TAG = b"TZVAULT1", 1, 16
DEFAULT_CHUNK = 1 << 20
HDR = struct.Struct(">8sHIQ32s32s")  # magic, version, chunk, plain_len, salt, commit

class VaultError(Exception):
    pass

# ---------- Shamir secret sharing over GF(256) ----------
_EXP, _LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i], _LOG[_x] = _x, _i
    _t = _x << 1
    if _t & 0x100:
        _t ^= 0x11B
    _x ^= _t
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]

def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]

def _div(a, b):
    if b == 0:
        raise ZeroDivisionError
    return 0 if a == 0 else _EXP[_LOG[a] - _LOG[b] + 255]

def shamir_split(secret: bytes, n: int, k: int):
    if not (1 < k <= n <= 255):
        raise VaultError("need 1 < k <= n <= 255")
    polys = [[b] + list(secrets.token_bytes(k - 1)) for b in secret]
    shares = []
    for x in range(1, n + 1):
        ys = bytearray()
        for p in polys:
            y = 0
            for coef in reversed(p):
                y = _mul(y, x) ^ coef
            ys.append(y)
        shares.append(f"TZS1:{k}:{x}:{bytes(ys).hex()}")
    return shares

def shamir_combine(share_strs):
    parsed = []
    for s in share_strs:
        try:
            tag, k, x, hx = s.strip().split(":")
            if tag != "TZS1":
                raise ValueError
            parsed.append((int(k), int(x), bytes.fromhex(hx)))
        except ValueError:
            raise VaultError("malformed share")
    if not parsed:
        raise VaultError("no shares given")
    k = parsed[0][0]
    xs = [p[1] for p in parsed]
    if any(p[0] != k for p in parsed) or len(set(xs)) != len(xs) or len({len(p[2]) for p in parsed}) != 1:
        raise VaultError("shares are inconsistent or duplicated")
    if len(parsed) < k:
        raise VaultError(f"need {k} shares, got {len(parsed)}")
    parsed = parsed[:k]
    out = bytearray()
    for i in range(len(parsed[0][2])):
        acc = 0
        for a, (_, xa, ya) in enumerate(parsed):
            num = den = 1
            for b, (_, xb, _) in enumerate(parsed):
                if a != b:
                    num, den = _mul(num, xb), _mul(den, xa ^ xb)
            acc ^= _mul(ya[i], _div(num, den))
        out.append(acc)
    return bytes(out)

# ---------- core ----------
def _derive(master: bytes, salt: bytes):
    key = HKDF(hashes.SHA256(), 32, salt, b"trapeze-vault/file-key/v1").derive(master)
    commit = HKDF(hashes.SHA256(), 32, salt, b"trapeze-vault/key-commit/v1").derive(master)
    return key, commit

def _aad(header: bytes, idx: int, last: bool) -> bytes:
    return hashlib.sha256(header).digest() + struct.pack(">QB", idx, 1 if last else 0)

def _nonce(idx: int) -> bytes:
    return struct.pack(">4xQ", idx)

def _nchunks(plain_len: int, chunk: int) -> int:
    return max(1, -(-plain_len // chunk))

def encrypt_file(src, dst, master: bytes, chunk=DEFAULT_CHUNK):
    if len(master) != 32:
        raise VaultError("master key must be 32 bytes")
    plain_len = os.path.getsize(src)
    salt = secrets.token_bytes(32)
    key, commit = _derive(master, salt)
    header = HDR.pack(MAGIC, VERSION, chunk, plain_len, salt, commit)
    aes, n = AESGCM(key), _nchunks(plain_len, chunk)
    d = os.path.dirname(os.path.abspath(dst))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tzv-")
    try:
        with os.fdopen(fd, "wb") as o, open(src, "rb") as i:
            o.write(header)
            for idx in range(n):
                o.write(aes.encrypt(_nonce(idx), i.read(chunk), _aad(header, idx, idx == n - 1)))
            if i.read(1):
                raise VaultError("source file changed while encrypting")
            o.flush(); os.fsync(o.fileno())
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise

def read_header(f):
    raw = f.read(HDR.size)
    if len(raw) != HDR.size:
        raise VaultError("file too short")
    magic, ver, chunk, plain_len, salt, commit = HDR.unpack(raw)
    if magic != MAGIC or ver != VERSION:
        raise VaultError("not a trapeze vault (or unsupported version)")
    if not (4096 <= chunk <= 1 << 28):
        raise VaultError("bad chunk size")
    return raw, chunk, plain_len, salt, commit

def decrypt_file(src, dst, master: bytes):
    with open(src, "rb") as i:
        header, chunk, plain_len, salt, commit = read_header(i)
        n = _nchunks(plain_len, chunk)
        expect = HDR.size + plain_len + n * TAG
        if os.path.getsize(src) != expect:
            raise VaultError("file size does not match header (truncated or extended)")
        key, want = _derive(master, salt)
        if not hmac.compare_digest(commit, want):
            raise VaultError("wrong key")
        aes = AESGCM(key)
        d = os.path.dirname(os.path.abspath(dst)) if dst else None
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tzv-") if dst else (None, None)
        try:
            o = os.fdopen(fd, "wb") if fd is not None else None
            for idx in range(n):
                size = min(chunk, plain_len - idx * chunk) + TAG
                try:
                    pt = aes.decrypt(_nonce(idx), i.read(size), _aad(header, idx, idx == n - 1))
                except Exception:
                    raise VaultError(f"authentication failed at chunk {idx}: data was modified")
                if o:
                    o.write(pt)
            if o:
                o.flush(); os.fsync(o.fileno()); o.close()
                os.replace(tmp, dst)
        except BaseException:
            if fd is not None:
                try: o.close()
                except Exception: pass
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)
            raise

# ---------- CLI ----------
def master_from_args(a, salt_for_scrypt=None):
    if a.shares:
        return shamir_combine([open(p).read() for p in a.shares])
    if a.keyfile:
        k = bytes.fromhex(open(a.keyfile).read().strip())
        if len(k) != 32:
            raise VaultError("keyfile must hold 64 hex chars")
        return k
    if a.passphrase_env:
        pw = os.environ.get(a.passphrase_env, "")
        if len(pw) < 12:
            raise VaultError("passphrase missing or shorter than 12 characters")
        return Scrypt(salt=b"trapeze-vault/passphrase/v1", length=32, n=2 ** 17, r=8, p=1).derive(pw.encode())
    raise VaultError("give --shares, --keyfile or --passphrase-env")

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen"); g.add_argument("--n", type=int, default=3); g.add_argument("--k", type=int, default=2)
    g.add_argument("--out-dir", required=True)
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name); p.add_argument("src"); p.add_argument("dst")
        p.add_argument("--shares", nargs="+"); p.add_argument("--keyfile"); p.add_argument("--passphrase-env")
    if True:
        sub.choices["encrypt"].add_argument("--chunk", type=int, default=DEFAULT_CHUNK)
    v = sub.add_parser("verify"); v.add_argument("src")
    v.add_argument("--shares", nargs="+"); v.add_argument("--keyfile"); v.add_argument("--passphrase-env")
    ins = sub.add_parser("inspect"); ins.add_argument("src")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            os.makedirs(a.out_dir, exist_ok=True)
            master = secrets.token_bytes(32)
            for idx, s in enumerate(shamir_split(master, a.n, a.k), 1):
                path = os.path.join(a.out_dir, f"share{idx}.txt")
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(s + "\n")
            print(f"wrote {a.n} shares to {a.out_dir}; any {a.k} reconstruct the key. Store them with different people/places.")
        elif a.cmd == "encrypt":
            encrypt_file(a.src, a.dst, master_from_args(a), a.chunk); print("encrypted", a.dst)
        elif a.cmd == "decrypt":
            decrypt_file(a.src, a.dst, master_from_args(a)); print("decrypted", a.dst)
        elif a.cmd == "verify":
            decrypt_file(a.src, None, master_from_args(a)); print("OK: every chunk authenticates")
        else:
            with open(a.src, "rb") as f:
                _, chunk, plain_len, salt, _ = read_header(f)
            print(f"trapeze vault v{VERSION}: chunk={chunk} plaintext_bytes={plain_len} chunks={_nchunks(plain_len, chunk)} salt={salt.hex()[:16]}...")
    except VaultError as e:
        sys.exit(f"error: {e}")

if __name__ == "__main__":
    main()
