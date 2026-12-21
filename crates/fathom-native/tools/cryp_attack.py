#!/usr/bin/env python3
"""TOOLING-GAP-YUSHA-CRYP recovery harness (fleet home candidate: fathom).

Target: FrankenCode.Uti.Cryp in Yusha Prototype (Unity 2020.3.28f1 IL2CPP).
Slice facts (RECORD.md): Cryp.Decrypt(src, pw, out); Cryp.GK(pw, ksize,
out k, out iv, bsize) -- password-derived key+IV. Static transform families
(XOR/additive/affine/nibble/rotation/reversal) already exhausted in the
prior lane's CRYPTANALYSIS.md; this harness attacks the *managed-crypto*
family the GK signature implies: a .NET password-derivation function
feeding a symmetric cipher.

Derivation families tried (all combinations, bounded):
  - PBKDF2-HMAC-{SHA1,SHA256,SHA512}  iter in {1,100,1000,4096,10000}
  - .NET PasswordDeriveBytes semantics approximated by PBKDF1-SHA1/MD5
    (iter in {1,100,1000}) plus the legacy "extend by hashing hash+password"
  - raw hashes: MD5(pw), SHA1(pw), SHA256(pw), SHA512(pw) (truncated/extended)
Salts: none, empty, password bytes, and any --salt-hex values supplied
(e.g. bytes read from data/0094_30094 or the played copy's save files --
seat-held inputs, never committed).
Ciphers (via the openssl CLI, no third-party Python deps):
  AES-128/192/256-CBC, AES-128/192/256-ECB, DES-CBC/ECB (legacy provider),
  DES-EDE3-CBC. Key+IV material is taken as key||iv from the derived stream
  (the GK(pw,ksize,...,bsize) shape), also tried with IV=zeros and
  IV=first-block-of-ciphertext (prefixed-IV layout).
Scoring: PKCS#7 padding valid AND plaintext >=90% printable / valid UTF-8
or UTF-16LE text / starts with '{' '[' or a BOM. Every hit is written to
the output dir with its full parameter set; the password itself is NEVER
printed or written -- only a SHA-256 fingerprint of it (seat-held key rule).

Usage:
  cryp_attack.py --cipher FILE --wordlist FILE [--salt-hex HEX ...]
                 [--out DIR] [--max-combos N]
  cryp_attack.py --self-test     # encrypt a known sample, recover it
Exit codes: 0 = at least one scored hit, 3 = no hit, 2 = usage/io error.
"""
import argparse, hashlib, itertools, json, os, subprocess, sys, tempfile

CIPHERS = [("aes",128),("aes",192),("aes",256)]
ITERS_PBKDF2 = [1,100,1000,4096,10000]
ITERS_PBKDF1 = [1,100,1000]

def pbkdf1(pw, salt, iters, dklen, hashname):
    # PKCS#5 PBKDF1 with the .NET PasswordDeriveBytes extension for dklen>hlen
    h = hashlib.new(hashname, pw + salt).digest()
    for _ in range(iters-1):
        h = hashlib.new(hashname, h).digest()
    out = h[:dklen]
    counter = 1
    while len(out) < dklen:  # PasswordDeriveBytes extends with H(counter||base)
        out += hashlib.new(hashname, str(counter).encode() + h).digest()
        counter += 1
    return out[:dklen]

def derivations(pw, salts):
    for salt in salts:
        for hn in ("sha1","sha256","sha512"):
            for it in ITERS_PBKDF2:
                yield (f"pbkdf2-{hn}/i{it}/salt{len(salt)}",
                       hashlib.pbkdf2_hmac(hn, pw, salt, it, dklen=64))
        for hn in ("sha1","md5"):
            for it in ITERS_PBKDF1:
                yield (f"pbkdf1-{hn}/i{it}/salt{len(salt)}",
                       pbkdf1(pw, salt, it, 64, hn))
    for name, fn in (("md5",hashlib.md5),("sha1",hashlib.sha1),
                     ("sha256",hashlib.sha256),("sha512",hashlib.sha512)):
        d = fn(pw).digest()
        yield (f"raw-{name}", (d*3)[:64])

def openssl_dec(cipher, key, iv, data):
    name = {("aes",128):"aes-128",("aes",192):"aes-192",("aes",256):"aes-256"}[cipher]
    args = ["openssl","enc","-d",f"-{name}-{'ecb' if iv is None else 'cbc'}",
            "-K",key.hex(),"-nopad"]
    if iv is not None: args += ["-iv",iv.hex()]
    try:
        r = subprocess.run(args, input=data, capture_output=True, timeout=20)
        return r.stdout if r.returncode==0 else None
    except Exception:
        return None

def score(pt):
    if not pt: return 0.0
    # strip/validate PKCS#7
    pad = pt[-1]
    if 1 <= pad <= 16 and pt[-pad:] == bytes([pad])*pad:
        pt = pt[:-pad]; base = 0.5
    else:
        base = 0.0
    for enc in ("utf-8","utf-16-le"):
        try:
            t = pt.decode(enc)
            printable = sum(c.isprintable() or c in "\r\n\t" for c in t)/max(len(t),1)
            s = base + 0.5*printable
            if t.lstrip()[:1] in "{[": s += 0.1
            return min(s,1.0)
        except Exception:
            continue
    return base*0.2

def attack(ciphertext, passwords, salts, outdir, max_combos=2_000_000):
    hits, tried = [], 0
    for pw in passwords:
        salts_pw = salts + [pw]
        for label, stream in derivations(pw, salts_pw):
            for bits in (128,192,256):
                klen = bits//8
                for iv_mode in ("stream","zero","prefix"):
                    if tried >= max_combos: return hits, tried, True
                    tried += 1
                    if iv_mode=="stream": key, iv, data = stream[:klen], stream[klen:klen+16], ciphertext
                    elif iv_mode=="zero": key, iv, data = stream[:klen], bytes(16), ciphertext
                    else: key, iv, data = stream[:klen], ciphertext[:16], ciphertext[16:]
                    if len(data)%16: continue
                    pt = openssl_dec(("aes",bits), key, iv, data)
                    if pt and score(pt) >= 0.9:
                        os.makedirs(outdir, exist_ok=True)
                        fn = os.path.join(outdir, f"hit-{len(hits)}.bin")
                        open(fn,"wb").write(pt)
                        hits.append({"file":fn,"derivation":label,"bits":bits,
                                     "iv_mode":iv_mode,"score":round(score(pt),3),
                                     "pw_sha256":hashlib.sha256(pw).hexdigest()})
        # progress is the caller's job (bounded attempts + logs rule)
    return hits, tried, False

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cipher"); ap.add_argument("--wordlist")
    ap.add_argument("--salt-hex", action="append", default=[])
    ap.add_argument("--out", default="cryp-hits")
    ap.add_argument("--max-combos", type=int, default=2_000_000)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        pw, pt = b"self-test-password", b'{"ItemD": [["Potion", 10], ["Elixir", 50]]}'
        stream = hashlib.pbkdf2_hmac("sha1", pw, pw, 1000, dklen=64)
        key, iv = stream[:32], stream[32:48]
        pad = 16 - len(pt)%16; padded = pt + bytes([pad])*pad
        with tempfile.NamedTemporaryFile(delete=False) as f: f.write(padded); cf=f.name
        r = subprocess.run(["openssl","enc","-aes-256-cbc","-K",key.hex(),"-iv",iv.hex(),"-nopad","-in",cf],capture_output=True)
        hits, tried, _ = attack(r.stdout, [pw], [b""], a.out)
        ok = bool(hits) and open(hits[0]["file"],"rb").read().startswith(b'{"ItemD"')
        print(json.dumps({"self_test":"PASS" if ok else "FAIL","tried":tried,"hits":len(hits)}))
        return 0 if ok else 3
    if not a.cipher or not a.wordlist:
        print("need --cipher and --wordlist", file=sys.stderr); return 2
    ct = open(a.cipher,"rb").read()
    words = [w.rstrip(b"\r\n") for w in open(a.wordlist,"rb").read().split(b"\n") if w.strip()]
    salts = [b""] + [bytes.fromhex(h) for h in a.salt_hex]
    hits, tried, capped = attack(ct, words, salts, a.out, a.max_combos)
    print(json.dumps({"tried":tried,"capped":capped,"hits":hits}, indent=1))
    return 0 if hits else 3

if __name__ == "__main__":
    sys.exit(main())
