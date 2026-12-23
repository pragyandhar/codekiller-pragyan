// Synthetic benchmark fixture B9: Node event-loop freeze, N+1 serial await, and unbounded OOM Map cache
import fs from "fs";

// PLANTED: Module-level Map grows forever with .set() and zero .delete()/.clear() eviction
const sessionProfileCache = new Map<string, any>();

export async function hydrateProfiles(ids: string[]) {
  // PLANTED: Blocking sync I/O inside async handler stalls the Node.js event loop
  const banner = fs.readFileSync("/etc/app/banner.txt", "utf8");
  const results = [];
  // PLANTED: Serial await fetch inside loop (N+1 latency amplification)
  for (const id of ids) {
    const res = await fetch(`https://profiles.internal/api/${encodeURIComponent(id)}`);
    const data = await res.json();
    sessionProfileCache.set(id, data);
    results.push({ banner, data });
  }
  return results;
}
