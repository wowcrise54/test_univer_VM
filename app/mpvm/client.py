"""Resource API composition. The legacy app.mpvm_client module only re-exports these types."""
from .asset_removal_api import AssetRemovalApi
from .asset_tree_api import AssetTreeApi
from .inventory_api import InventoryApi
from .scanner_api import ScannerApi


class MpVmClient(InventoryApi, AssetTreeApi, ScannerApi, AssetRemovalApi):
    """All resource groups share one authenticated transport and request budget."""
