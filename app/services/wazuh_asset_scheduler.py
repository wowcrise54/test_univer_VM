"""Keep local Wazuh assessments up to date independently of card views."""

from datetime import UTC, datetime, timedelta
from threading import Event

from ..diagnostics import log_exception
from ..repositories.asset_cards import wazuh_match
from .wazuh_asset_match import reconcile_asset

POLL_SECONDS = 60
RECHECK_INTERVAL = timedelta(hours=1)
BATCH_SIZE = 50


def reconcile_due_assets(stop: Event) -> None:
    cutoff = datetime.now(UTC) - RECHECK_INTERVAL
    after = ""
    while not stop.is_set():
        asset_ids = wazuh_match.due_asset_ids(after, cutoff, BATCH_SIZE)
        if not asset_ids:
            return
        for asset_id in asset_ids:
            if stop.is_set():
                return
            try:
                reconcile_asset(asset_id, cutoff, stop)
            except Exception:
                log_exception("wazuh-cti", "wazuh.asset_assessment.failed", asset_id=asset_id)
        after = asset_ids[-1]
