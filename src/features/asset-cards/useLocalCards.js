import {
  keepPreviousData,
  QueryClient,
  QueryClientContext,
  useQuery,
} from "@tanstack/react-query";
import { useContext, useState } from "react";
import { api } from "../../api/client.js";
import { clampNumber } from "../../shared/values.js";

function listPath(search, limit, sorting) {
  const params = new URLSearchParams({
    limit: String(clampNumber(limit, 1000, 1, 50000)),
  });
  if (search.trim()) params.set("q", search.trim());
  params.set("sort_by", sorting.key);
  params.set("sort_dir", sorting.direction);
  return `/api/asset-cards/local?${params}`;
}

export function useLocalCards(user, search, limit, sort) {
  const shared = useContext(QueryClientContext);
  const [isolated] = useState(() => shared ?? new QueryClient());
  const client = shared ?? isolated;
  const [path, setPath] = useState(() => listPath(search, limit, sort));
  const options = (url) => ({
    queryKey: ["asset-cards", user?.id ?? user?.username, url],
    queryFn: ({ signal }) => api(url, { signal }),
    retry: false,
    gcTime: 0,
    staleTime: 500,
    refetchOnWindowFocus: false,
  });
  const { data, isFetching, error } = useQuery(
    {
      ...options(path),
      placeholderData: (previous, query) =>
        query?.queryKey[1] === (user?.id ?? user?.username)
          ? keepPreviousData(previous)
          : undefined,
    },
    client,
  );

  function refreshLocalCards(sorting = sort, query = search) {
    const next = listPath(query, limit, sorting);
    setPath(next);
    return client.fetchQuery({ ...options(next), staleTime: 0 });
  }

  function setCards(update) {
    const { queryKey } = options(path);
    void client.cancelQueries({ queryKey, exact: true });
    client.setQueryData(queryKey, (previous) => ({
      ...previous,
      rows: update(previous?.rows || []),
    }));
  }

  return {
    cards: data?.rows || [],
    isFetching,
    error,
    appliedSearch: new URLSearchParams(path.split("?")[1]).get("q") || "",
    refreshLocalCards,
    setCards,
  };
}
