"""Auto-detecting Wiki Adapter Registry for SentinalWikiSpider."""

from __future__ import annotations

from sentinal_wiki_spider.crawler.adapters.base import (
    AdapterExtractionResult,
    BaseWikiAdapter,
    ExtractedRevisionRecord,
)
from sentinal_wiki_spider.crawler.adapters.generic_wiki import DokuPmMoinWikiAdapter
from sentinal_wiki_spider.crawler.adapters.mediawiki import MediaWikiAdapter
from sentinal_wiki_spider.crawler.adapters.oddmuse import OddmuseAdapter
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import UseModProWikiAdapter
from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot

WIKI_ADAPTER_REGISTRY: list[BaseWikiAdapter] = [
    UseModProWikiAdapter(),
    OddmuseAdapter(),
    MediaWikiAdapter(),
    DokuPmMoinWikiAdapter(),
]


def select_wiki_adapter(
    url: str,
    snapshot: WikiPageSnapshot,
    engine_hint: str | None = None,
) -> BaseWikiAdapter:
    """Select the most specific wiki adapter matching `url`, `snapshot`, or `engine_hint`."""
    if engine_hint and engine_hint not in ("none", "generic_wiki"):
        if engine_hint in ("dokuwiki", "pmwiki", "moinmoin"):
            return WIKI_ADAPTER_REGISTRY[-1]
        for adapter in WIKI_ADAPTER_REGISTRY:
            if adapter.wiki_engine == engine_hint:
                return adapter
    for adapter in WIKI_ADAPTER_REGISTRY:
        if adapter.matches(url, snapshot, engine_hint=engine_hint):
            return adapter
    return DokuPmMoinWikiAdapter()


__all__ = [
    "AdapterExtractionResult",
    "BaseWikiAdapter",
    "DokuPmMoinWikiAdapter",
    "ExtractedRevisionRecord",
    "MediaWikiAdapter",
    "OddmuseAdapter",
    "UseModProWikiAdapter",
    "WIKI_ADAPTER_REGISTRY",
    "select_wiki_adapter",
]
