from __future__ import annotations

import threading
import time
from typing import Optional

from fastapi import FastAPI

from crypto_core.quote import ChipAuthority
from proto.schemas import Collateral


class PccsService:
    """
    Intranet PCCS (Provisioning Certification Caching Service):
    Caches chip manufacturer collateral (PCK chain, TCB Info, CRL) so horizontal scale-out
    worker nodes never thundering-herd external chip manufacturer endpoints.
    """

    def __init__(self, chip_authority: ChipAuthority, cache_ttl_seconds: int = 300) -> None:
        self._chip_authority = chip_authority
        self._cache_ttl = cache_ttl_seconds
        self._lock = threading.Lock()
        self._cached_collateral: Optional[Collateral] = None
        self._cached_at: float = 0.0
        self.upstream_fetches: int = 0
        self.cache_hits: int = 0

    def get_collateral(self, force_refresh: bool = False) -> Collateral:
        with self._lock:
            now = time.time()
            if (
                not force_refresh
                and self._cached_collateral is not None
                and (now - self._cached_at) < self._cache_ttl
            ):
                self.cache_hits += 1
                return self._cached_collateral.model_copy(deep=True)

            self.upstream_fetches += 1
            self._cached_collateral = self._chip_authority.build_collateral()
            self._cached_at = now
            return self._cached_collateral.model_copy(deep=True)


def create_app(pccs: PccsService) -> FastAPI:
    app = FastAPI(title="Intranet PCCS Cache")

    @app.get("/v1/collateral")
    def get_collateral():
        return pccs.get_collateral().model_dump()

    @app.get("/v1/stats")
    def stats():
        return {"upstream_fetches": pccs.upstream_fetches, "cache_hits": pccs.cache_hits}

    return app
