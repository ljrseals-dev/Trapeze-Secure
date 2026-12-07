import os, sys, tempfile, unittest, secrets, itertools
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vault

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.key = secrets.token_bytes(32)
    def p(self, n): return os.path.join(self.d, n)
    def write(self, name, data):
        open(self.p(name), "wb").write(data); return self.p(name)
    def enc(self, data, chunk=4096):
        src = self.write("in", data); vault.encrypt_file(src, self.p("enc"), self.key, chunk); return self.p("enc")
    def dec(self, enc, key=None):
        vault.decrypt_file(enc, self.p("out"), key or self.key); return open(self.p("out"), "rb").read()

    def test_roundtrip_sizes(self):
        for n in (0, 1, 4095, 4096, 4097, 3 * 4096, 10000):
            data = secrets.token_bytes(n)
            self.assertEqual(self.dec(self.enc(data)), data, n)
    def test_ciphertext_differs_each_time(self):
        data = b"x" * 5000
        a = open(self.enc(data), "rb").read(); b = open(self.enc(data), "rb").read()
        self.assertNotEqual(a, b)
    def test_wrong_key(self):
        e = self.enc(b"hello" * 1000)
        with self.assertRaisesRegex(vault.VaultError, "wrong key"):
            self.dec(e, secrets.token_bytes(32))
    def test_bit_flip_every_region(self):
        e = self.enc(secrets.token_bytes(9000)); raw = open(e, "rb").read()
        for pos in (0, 9, 20, 40, 100, len(raw) // 2, len(raw) - 1):
            bad = bytearray(raw); bad[pos] ^= 1
            open(self.p("bad"), "wb").write(bad)
            with self.assertRaises(vault.VaultError, msg=f"flip at {pos}"):
                vault.decrypt_file(self.p("bad"), self.p("o2"), self.key)
            self.assertFalse(os.path.exists(self.p("o2")))
    def test_truncation_and_extension(self):
        raw = open(self.enc(secrets.token_bytes(9000)), "rb").read()
        for bad in (raw[:-1], raw[: vault.HDR.size + 4096 + 16], raw + b"\0"):
            open(self.p("bad"), "wb").write(bad)
            with self.assertRaises(vault.VaultError):
                vault.decrypt_file(self.p("bad"), self.p("o2"), self.key)
    def test_chunk_swap(self):
        raw = bytearray(open(self.enc(secrets.token_bytes(3 * 4096)), "rb").read())
        s = 4096 + 16; o = vault.HDR.size
        raw[o:o + s], raw[o + s:o + 2 * s] = raw[o + s:o + 2 * s], raw[o:o + s]
        open(self.p("bad"), "wb").write(raw)
        with self.assertRaisesRegex(vault.VaultError, "authentication failed"):
            vault.decrypt_file(self.p("bad"), self.p("o2"), self.key)
    def test_no_plaintext_left_on_failure(self):
        raw = bytearray(open(self.enc(secrets.token_bytes(9000)), "rb").read()); raw[-1] ^= 1
        open(self.p("bad"), "wb").write(raw)
        with self.assertRaises(vault.VaultError):
            vault.decrypt_file(self.p("bad"), self.p("o2"), self.key)
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith(".tzv-")], [])
    def test_shamir_any_k_of_n(self):
        shares = vault.shamir_split(self.key, 5, 3)
        for combo in itertools.combinations(shares, 3):
            self.assertEqual(vault.shamir_combine(list(combo)), self.key)
        self.assertEqual(vault.shamir_combine(shares), self.key)
    def test_shamir_below_threshold_fails(self):
        shares = vault.shamir_split(self.key, 5, 3)
        with self.assertRaises(vault.VaultError):
            vault.shamir_combine(shares[:2])
        with self.assertRaises(vault.VaultError):
            vault.shamir_combine([shares[0], shares[0], shares[1]])
    def test_cli_end_to_end(self):
        kd = self.p("keys"); vault.main(["keygen", "--out-dir", kd, "--n", "3", "--k", "2"])
        src = self.write("m.bin", secrets.token_bytes(50000))
        vault.main(["encrypt", src, self.p("m.enc"), "--shares", kd + "/share1.txt", kd + "/share3.txt", "--chunk", "8192"])
        vault.main(["verify", self.p("m.enc"), "--shares", kd + "/share2.txt", kd + "/share3.txt"])
        vault.main(["decrypt", self.p("m.enc"), self.p("m.out"), "--shares", kd + "/share1.txt", kd + "/share2.txt"])
        self.assertEqual(open(src, "rb").read(), open(self.p("m.out"), "rb").read())
        with self.assertRaises(SystemExit):
            vault.main(["verify", self.p("m.enc"), "--shares", kd + "/share1.txt"])

if __name__ == "__main__":
    unittest.main(verbosity=1)
