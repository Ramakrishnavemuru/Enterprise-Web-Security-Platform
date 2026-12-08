import base64
import hashlib
from cryptography.fernet import Fernet
from fastapi import HTTPException
from app.core.config import settings


# A stable application secret is required to resume queued credentialed lab tests.
def _fernet():
    if not getattr(settings, "persistent_secret", False):
        raise HTTPException(
            422, "Set a persistent JWT_SECRET before configuring lab test tokens"
        )
    derived = hashlib.sha256(
        b"lab-test-token-v1:" + settings.jwt_secret.encode()
    ).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_token(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_token(value: str) -> str:
    return _fernet().decrypt(value.encode()).decode()
