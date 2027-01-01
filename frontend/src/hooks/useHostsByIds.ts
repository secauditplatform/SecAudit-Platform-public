import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { qk } from "../api/queryKeys";

// shortcut: lookups above 500 ids are dropped, raise this when a screen must name more than one page of hosts
const MAX_LOOKUP_IDS = 500;

export function useHostsByIds(ids: readonly number[]) {
  const key = useMemo(() => {
    const unique = [...new Set(ids.filter((id) => Number.isInteger(id) && id > 0))];
    unique.sort((a, b) => a - b);
    return unique.slice(0, MAX_LOOKUP_IDS);
  }, [ids]);

  return useQuery({
    queryKey: qk.of("hosts", "by-ids", key),
    queryFn: () => api.hosts({ ids: key }),
    enabled: key.length > 0,
  });
}
