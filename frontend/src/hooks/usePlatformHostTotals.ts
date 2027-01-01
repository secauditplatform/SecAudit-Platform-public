import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { qk } from "../api/queryKeys";

export type PlatformHostTotals = Record<"linux" | "windows" | "unix" | "network", number>;

const PLATFORMS = ["linux", "windows", "unix", "network"] as const;

/** Total hosts per operations platform (4 tiny `limit=1` requests, cached for 60s). */
export function usePlatformHostTotals() {
  return useQuery({
    queryKey: qk.of("hosts-platform-totals"),
    queryFn: async () => {
      const totals = await Promise.all(
        PLATFORMS.map(async (platform) => {
          const page = await api.hosts({ platform, limit: 1 });
          return [platform, page.total] as const;
        }),
      );
      return Object.fromEntries(totals) as PlatformHostTotals;
    },
    staleTime: 60_000,
  });
}
