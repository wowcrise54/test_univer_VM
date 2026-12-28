import { useCallback, useEffect, useMemo, useState } from "react";
import { recordFrontendEvent } from "../diagnostics.js";
import {
  defaultRoutePath,
  normalizeRoutePath,
  routeById,
  routeByPath,
} from "./navigation.js";

function routePathFromHash(hash) {
  const id = String(hash || "").replace(/^#/, "");
  return routeById(id)?.path || null;
}

function currentBrowserLocation() {
  if (typeof window === "undefined")
    return { path: defaultRoutePath, search: "" };
  const legacyPath =
    window.location.pathname === "/"
      ? routePathFromHash(window.location.hash)
      : null;
  return {
    path: normalizeRoutePath(legacyPath || window.location.pathname),
    search: window.location.search,
  };
}

export function useRouter() {
  const [location, setLocation] = useState(currentBrowserLocation);
  const { path, search, pageId = 0 } = location;

  useEffect(() => {
    const initialLocation = currentBrowserLocation();
    if (
      typeof window !== "undefined" &&
      window.location.pathname !== initialLocation.path
    ) {
      window.history.replaceState(
        {},
        "",
        initialLocation.path + initialLocation.search,
      );
    }
    setLocation(initialLocation);

    const handlePopState = () => {
      const nextLocation = currentBrowserLocation();
      setLocation((currentLocation) => {
        recordFrontendEvent("ui.navigation", {
          from: currentLocation.path,
          to: nextLocation.path,
          navigation_type: "popstate",
        });
        return { ...nextLocation, pageId: (currentLocation.pageId ?? 0) + 1 };
      });
    };
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  const navigate = useCallback(
    (targetPath, { preservePage = false } = {}) => {
      const target = new URL(String(targetPath || "/"), window.location.origin);
      const nextPath = normalizeRoutePath(target.pathname);
      const nextSearch = target.search;
      if (nextPath === path && nextSearch === window.location.search) return;
      const keep = preservePage && nextPath === path;
      recordFrontendEvent("ui.navigation", {
        from: path,
        to: nextPath,
        navigation_type: "push",
      });
      window.history.pushState({}, "", nextPath + nextSearch);
      // Changing a selection on the current page must not destroy its form,
      // scroll position or focus. History navigation restores the whole entry.
      setLocation((previous) => ({
        path: nextPath,
        search: nextSearch,
        pageId: (previous.pageId ?? 0) + (keep ? 0 : 1),
      }));
      if (!keep) window.scrollTo({ top: 0, behavior: "instant" });
    },
    [path],
  );

  const route = useMemo(() => routeByPath(path), [path]);
  return { navigate, path, search, pageId, route };
}
