"""Password registration and login using Argon2 hashes."""


def hash_password(password: str) -> str:
    raise NotImplementedError


def verify_password(stored_hash: str, password: str) -> bool:
    raise NotImplementedError


def register_user(username: str, password: str) -> None:
    raise NotImplementedError


def authenticate(username: str, password: str) -> bool:
    raise NotImplementedError
