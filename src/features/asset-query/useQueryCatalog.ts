import { useContext, useEffect, useState } from "react";
import {
  QueryClient,
  QueryClientContext,
  useQuery,
} from "@tanstack/react-query";
import { api } from "../../api/client.js";

type Field = {
  field_path: string;
  field_name: string;
  value_type: string;
  asset_count: number;
};
export type Coverage = { indexed_cards: number; total_cards: number };
export type Preset = {
  id: string;
  kind: string;
  name: string;
  description: string;
  defaults?: Record<string, string>;
  columns: Array<{ key: string; label: string }>;
};
type View = { id: number; name: string; filters: Record<string, unknown> };
type Rows<T> = { rows: T[] };
type Notify = (message: string, level: "error") => void;
const EMPTY: never[] = [];

function useCatalogResource<T>(
  client: QueryClient,
  user: string,
  url: string,
  description: string,
  notify: Notify,
) {
  const key = ["asset-query", user, url] as const;
  const query = useQuery<T, Error>(
    {
      queryKey: key,
      queryFn: ({ signal }) => api(url, { signal }),
      gcTime: 0,
      retry: false,
      refetchOnWindowFocus: false,
    },
    client,
  );
  const error = query.error;
  useEffect(() => {
    if (error)
      notify(`${description}: ${error.message || String(error)}`, "error");
  }, [description, error, notify]);
  return { data: query.data, error, loading: query.isPending, key };
}

export function useQueryCatalog(user: string, notify: Notify) {
  const shared = useContext(QueryClientContext);
  const [client] = useState(() => shared ?? new QueryClient());
  const fields = useCatalogResource<Rows<Field> & Coverage>(
    client,
    user,
    "/api/asset-card-query/fields?limit=500",
    "Не удалось загрузить поля карточек",
    notify,
  );
  const views = useCatalogResource<Rows<View>>(
    client,
    user,
    "/api/saved-views?route=asset-query",
    "Не удалось загрузить сохранённые выборки",
    notify,
  );
  const presets = useCatalogResource<Rows<Preset>>(
    client,
    user,
    "/api/asset-card-query/presets",
    "Не удалось загрузить пресеты",
    notify,
  );

  function setSavedViews(update: (rows: View[]) => View[]) {
    void client.cancelQueries({ queryKey: views.key, exact: true });
    client.setQueryData<Rows<View>>(views.key, (previous) => ({
      rows: update(previous?.rows ?? []),
    }));
  }

  return {
    catalog: fields.data?.rows ?? EMPTY,
    catalogState: fields,
    coverage: fields.data,
    presets: presets.data?.rows ?? EMPTY,
    presetsState: presets,
    savedViews: views.data?.rows ?? EMPTY,
    setSavedViews,
    viewsState: views,
  };
}
