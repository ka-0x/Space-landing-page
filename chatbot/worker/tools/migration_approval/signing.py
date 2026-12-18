"""Production signing interface; no production key implementation is included."""

from typing import Protocol


class ApprovalSigner(Protocol):
    """Adapter contract for a protected KMS or signing service."""

    @property
    def algorithm(self) -> str:
        """Return the signing algorithm identifier."""

    @property
    def key_id(self) -> str:
        """Return a non-secret identifier for the managed signing key."""

    def sign(self, canonical_record: bytes) -> str:
        """Sign canonical record bytes and return an encoded signature."""

    def verify(self, canonical_record: bytes, signature: str) -> bool:
        """Verify a signature using the configured trusted key."""
