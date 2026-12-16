# DNS cache

Foghorn stores recent DNS answers so repeat queries for the same name and
type are served from the cache instead of going upstream again. A cache hit
answers immediately with the stored response; a miss forwards upstream and
stores the result for the response's TTL.

The backend is chosen with `server.cache.module` and configured with
`server.cache.config`. The default module is `in_memory_ttl`; setting
`module: none` disables caching entirely.

## Backends

| Module | Aliases | Notes |
|---|---|---|
| `in_memory_ttl` | `memory`, `ttl` | Default. Process-local TTL cache with capacity eviction; entries live only until restart. |
| `sqlite3` | `sqlite`, `sqlite_cache` | Persistent file-backed cache; entries survive restarts, single-node. |
| `redis` | `valkey` | Shared cache for multiple foghorn instances; needs a Redis/Valkey server. |
| `memcached` | `memcache` | Shared cache; needs a memcached server. |
| `mongodb` | `mongo` | Document-store backend; needs a MongoDB server. |
| `mysql` | `mariadb`, `mysql_cache` | SQL table backend; needs a MySQL/MariaDB server. |
| `postgres` | `postgresql`, `pg` | SQL table backend; needs a PostgreSQL server. |
| `none` | `off`, `disabled`, `no_cache`, `null` | Caching disabled; every query goes upstream. |

Example configs for each backend live in `example_configs/cache_*.yaml`.

## Configuration

```yaml
server:
  cache:
    module: in_memory_ttl
    config:
      min_cache_ttl: 60        # floor (seconds) applied to cached responses
      max_size: 65536          # entry cap (hard-capped at 65536)
      pct_nxdomain: 0.10       # share of the cap reserved for NXDOMAIN entries
      eviction_policy: lfu     # capacity eviction policy
```

Common keys across backends:

- `min_cache_ttl` — non-negative TTL floor in seconds applied when storing
  responses (`0` disables clamping).
- `max_size` and `pct_nxdomain` — capacity split between positive answers
  and NXDOMAIN entries, so negative caching cannot evict all positive
  entries (in-memory and sqlite backends).
- `eviction_policy` — capacity eviction policy for the in-memory backend
  (default `lfu`).

Backend-specific keys:

- `sqlite3`: `db_path` (or `path`), `namespace` (alias `table`),
  `journal_mode` (for example `WAL`).
- `redis`, `memcached`, `mongodb`: connection settings (`url`/`uri`, `host`,
  `port`) plus `namespace`.
- `mysql`, `postgres`: `host`, `port`, `user`, `password`, `database`
  (default `foghorn_cache`).

## Statistics

The admin UI reports cache activity in two places:

- The dashboard **DNS cache** panel shows the hit rate and a per-store table
  (entries, live/expired counts, calls, hits, misses, hit %).
- The **Cache** plugin page lists the same tables plus a decorated-cache
  breakdown (per decorated lookup function: backend, TTL, size, calls, hits,
  misses) and a summary (backend, namespace, TTL floor, eviction policy,
  NXDOMAIN budget, totals).

Hit/miss/call counters accumulate from process start, while entry counts
reflect what the backend currently holds — the `sqlite3` backend keeps its
entries across restarts, so its table repopulates after a restart while its
counters start over. Purging removes expired entries from the entry counts
but not from the call/hit/miss totals.
