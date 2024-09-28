from getpass import getpass
import base64
import json
import sys
import pyotp
from pathlib import Path
import qrcode

from cryptography import exceptions
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hashes import SHA256


def decrypt(encrypted, passphrase):
    credentials_enc, pbkdf2_salt, nonce = map(base64.b64decode, encrypted.split(":"))
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=32, salt=pbkdf2_salt, iterations=10000)
    key = kdf.derive(passphrase.encode())
    aesgcm = AESGCM(key)
    credentials_dec = aesgcm.decrypt(nonce, credentials_enc, None)
    dec = json.loads(credentials_dec.decode())
    return dec


if __name__ == "__main__":
    path = Path(sys.argv[1])

    with path.open() as backup_file:
        data = backup_file.read()
        data = json.loads(data)

    while True:
        try:
            passphrase = getpass("Enter password: ")
            decrypted_services = decrypt(data["servicesEncrypted"], passphrase)
        except Exception as e:
            print(e)
            continue
        break

    for service in decrypted_services:
        otp_info = service["otp"]
        uri = {}
        account = uri["name"] = otp_info.get("account")
        issuer = uri["issuer_name"] = service["name"]
        uri = {k: v for k, v in uri.items() if v is not None}
        uri = pyotp.totp.TOTP(service["secret"]).provisioning_uri(**uri)

        print(f"service: {issuer}")
        if account is not None:
            print(f"account: {account}")

        qr = qrcode.QRCode()
        qr.add_data(uri)
        qr.print_ascii()
