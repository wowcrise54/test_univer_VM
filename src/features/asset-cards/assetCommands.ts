import type {
  AssetCardBuildBatchJobRequest,
  AssetCardBuildJobRequest,
  AssetCardBulkRefreshRequest,
  AssetCardRefreshScanRequest,
} from "../../api/assetCommands.generated";
import { clampNumber } from "../../shared/values.js";

interface BuildForm {
  timeline_timestamp: string;
  limit_per_collection: string;
  max_items_per_collection: string;
  max_depth: string;
  docker_vulnerability_pdql: string;
}

function buildOptions(form: BuildForm) {
  return {
    timeline_timestamp: form.timeline_timestamp
      ? Number(form.timeline_timestamp)
      : null,
    limit_per_collection: clampNumber(form.limit_per_collection, 5000, 1, 5000),
    max_items_per_collection: clampNumber(
      form.max_items_per_collection,
      5000,
      1,
      50000,
    ),
    max_depth: clampNumber(form.max_depth, 64, 0, 64),
    docker_vulnerability_pdql: form.docker_vulnerability_pdql,
  };
}

export function buildCommand(
  asset_id: string,
  form: BuildForm,
): AssetCardBuildJobRequest {
  return { asset_id, ...buildOptions(form) };
}

export function batchCommand(
  asset_ids: string[],
  form: BuildForm,
): AssetCardBuildBatchJobRequest {
  return { asset_ids, ...buildOptions(form) };
}

export function refreshCommand(): AssetCardRefreshScanRequest {
  return {};
}

export function bulkCommand(
  template: string,
  parallelism: string,
  maximum: number,
): AssetCardBulkRefreshRequest {
  return {
    selection: "all",
    template_task_id: template || null,
    parallelism: clampNumber(parallelism, maximum, 1, maximum),
  };
}
