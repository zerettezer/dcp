"""Encrypted storage of the profile files.
One key comes from the password with scrypt. Every file is AES-256-GCM.
Nothing about contacts, cards, mailboxes or settings is readable on disk."""
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class WrongPassword(ValueError):
    pass


class Vault:
    def __init__(self, home: Path, passphrase: bytes):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        salt_path = self.home / "vault.salt"
        if salt_path.exists():
            salt = salt_path.read_bytes()
        else:
            salt = os.urandom(16)
            self._write_raw(salt_path, salt)
        n = int(os.environ.get("SECCHAT_SCRYPT_N", 2 ** 17))   # 128 MiB of memory by default
        self._aes = AESGCM(Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(passphrase))
        check = self.home / "vault.check"
        if check.exists():
            blob = check.read_bytes()
            try:
                self._aes.decrypt(blob[:12], blob[12:], b"check")
            except InvalidTag:
                raise WrongPassword("wrong password") from None
        else:
            nonce = os.urandom(12)
            self._write_raw(check, nonce + self._aes.encrypt(nonce, b"ok", b"check"))

    @staticmethod
    def _write_raw(path: Path, data: bytes) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def read(self, name: str):
        path = self.home / (name + ".enc")
        if not path.exists():
            return None
        blob = path.read_bytes()
        try:
            return json.loads(self._aes.decrypt(blob[:12], blob[12:], name.encode()))
        except InvalidTag:
            raise WrongPassword("file %s is damaged or the password is wrong" % path.name) from None

    def write(self, name: str, obj) -> None:
        nonce = os.urandom(12)
        ct = self._aes.encrypt(nonce, json.dumps(obj).encode(), name.encode())
        self._write_raw(self.home / (name + ".enc"), nonce + ct)

    def delete(self, name: str) -> None:
        (self.home / (name + ".enc")).unlink(missing_ok=True)

    def migrate_plain(self, names=("config", "contacts", "cards", "intro")) -> None:
        """Move old plain JSON files into the vault and remove them."""
        for name in names:
            old = self.home / (name + ".json")
            if old.exists():
                if self.read(name) is None:
                    self.write(name, json.loads(old.read_text()))
                old.unlink()
