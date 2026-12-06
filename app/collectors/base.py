from __future__ import annotations

from abc import ABC, abstractmethod

from app.models.environment import HostInfo
from app.models.migration import VMInfo


class CollectorError(RuntimeError):
    pass


class Collector(ABC):
    @abstractmethod
    def collect_host(self) -> HostInfo:
        raise NotImplementedError

    @abstractmethod
    def collect_vm(self, identifier: str) -> VMInfo:
        raise NotImplementedError
