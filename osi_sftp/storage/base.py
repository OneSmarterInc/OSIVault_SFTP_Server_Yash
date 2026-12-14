"""
Abstract Storage Backend interface for Files.com-grade multi-cloud storage fabric.
"""

from abc import ABC, abstractmethod
from typing import BinaryIO, List, Dict, Any


class StorageBackend(ABC):
    backend_name: str = "abstract"

    @abstractmethod
    def resolve_key(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> str:
        """Maps (scope_id, virtual_path) to a backend object key or path."""

    @abstractmethod
    def exists(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        """Returns True if object exists in storage."""

    @abstractmethod
    def write_from_stream(self, scope_id: str, virtual_path: str, stream: BinaryIO, encrypted: bool = True) -> int:
        """Atomically writes bytes from stream and returns stored byte count."""

    @abstractmethod
    def open_read_stream(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> BinaryIO:
        """Opens a binary readable stream for the stored object."""

    @abstractmethod
    def delete(self, scope_id: str, virtual_path: str, encrypted: bool = True) -> bool:
        """Deletes object if present; returns True if deleted."""

    @abstractmethod
    def usage_bytes(self, scope_id: str) -> int:
        """Returns total physical bytes used by scope_id."""

    @abstractmethod
    def list_objects(self, scope_id: str, prefix: str = "/") -> List[Dict[str, Any]]:
        """Lists objects under scope_id/prefix."""
