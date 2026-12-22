/**
 * Cloudflare Worker — WAF events dashboard (multi-account)
 *
 * Endpoints:
 *   GET /api/accounts                              → list of configured accounts (id + label) + ids of incomplete ones
 *   GET /api/zones?account=<id>                    → list of zones for the given account
 *   GET /api/log?account=<id>&zone=<id>&...        → individual events (firewallEventsAdaptive)
 *   GET /api/stats?account=<id>&zone=<id>&...      → WAF aggregations (firewallEventsAdaptive, client-side grouped)
 *   GET /api/http-stats?account=<id>&zone=<id>&... → HTTP traffic + edge performance (httpRequestsAdaptiveGroups, server-side grouped)
 *   GET /api/http-settings?account=<id>&zone=<id>   → HTTP dataset limits for the zone (retention / max query window)
 *   GET /api/waf-settings?account=<id>&zone=<id>    → WAF dataset limit for the zone
 *   GET /api/export.csv?account=<id>&zone=<id>&... → CSV export of raw events (up to 10 000 rows)
 *
 * Configuration (everything as Worker secrets — nothing in the repo):
 *   For each CF account create THREE secrets:
 *     CFACC_<ID>_LABEL     – what appears in the UI dropdown (e.g. "ACME Inc.")
 *     CFACC_<ID>_ACCOUNT   – Cloudflare Account ID (32 hex chars)
 *     CFACC_<ID>_TOKEN     – Cloudflare API token (read-only)
 *   <ID> is any short identifier [A-Z0-9_], it appears in the URL as ?account=<id> (case-insensitive).
 *
 *   Example — two accounts:
 *     CFACC_PERSONAL_LABEL   = "My account"
 *     CFACC_PERSONAL_ACCOUNT = "abc123..."
 *     CFACC_PERSONAL_TOKEN   = "cf_xxx"
 *     CFACC_ACME_LABEL       = "ACME Inc."
 *     CFACC_ACME_ACCOUNT     = "def456..."
 *     CFACC_ACME_TOKEN       = "cf_yyy"
 *
 *   Adding a new account = three new secrets, nothing existing changes.
 *   Token rotation = overwrite just CFACC_<ID>_TOKEN.
 *
 * Access protection: the Worker must sit behind Cloudflare Access. Every production /api request
 * also requires in-code JWT verification via CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD. Local
 * development must explicitly set ALLOW_UNAUTHENTICATED_LOCAL_DEV=true.
 */

import { staticSecurityHeaders } from "./security-headers";

export interface Env {
  ASSETS: Fetcher;
  // CFACC_*_LABEL / _ACCOUNT / _TOKEN per account; CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD in
  // production; ALLOW_UNAUTHENTICATED_LOCAL_DEV=true only in local .dev.vars.
  [key: string]: unknown;
}

type Account = {
  id: string;
  label: string;
  accountId: string;
  token: string;
};

const CF_API = "https://api.cloudflare.com/client/v4";
const CF_GRAPHQL = "https://api.cloudflare.com/client/v4/graphql";

// Hard timeout for upstream Cloudflare requests so a stalled call cannot pin the Worker until the
// platform limit. AbortSignal.timeout rejects with a TimeoutError DOMException, surfaced as 504.
const CF_FETCH_TIMEOUT_MS = 20000;

async function timedFetch<T>(
  input: string,
  init: RequestInit,
  consume: (response: Response) => Promise<T>,
): Promise<T> {
  const signal = AbortSignal.timeout(CF_FETCH_TIMEOUT_MS);
  let response: Response | undefined;
  try {
    response = await fetch(input, { ...init, signal });
    return await consume(response);
  } catch (e) {
    if (signal.aborted || (e instanceof DOMException && e.name === "TimeoutError")) {
      throw new HttpError(504, "upstream request to Cloudflare timed out");
    }
    if (!response) {
      // No response at all: a connection failure, not a bug in this Worker.
      console.error("Upstream connection error:", e);
      throw new HttpError(502, "upstream request to Cloudflare failed");
    }
    throw e;
  }
}

export type Filters = {
  zoneTag: string;
  datetimeGeq: string;
  datetimeLeq: string;
  action?: string[];
  clientCountryName?: string[];
  clientRequestHTTPHost?: string[];
  clientRequestPath?: string[];
  ruleId?: string[];
  source?: string[];
  clientAsn?: number[];
  userAgent?: string[];
  limit: number;
};

/** One raw row of `firewallEventsAdaptive`, as selected by the Events query. */
type WafEvent = {
  datetime?: string;
  action?: string;
  source?: string;
  clientIP?: string;
  // Cloudflare serializes this UInt32 as a string in raw rows; tolerate a number as well.
  clientAsn?: string | number | null;
  clientCountryName?: string;
  clientASNDescription?: string;
  clientRequestHTTPHost?: string;
  clientRequestPath?: string;
  clientRequestHTTPMethodName?: string;
  userAgent?: string;
  ruleId?: string;
  rayName?: string;
};

// Hard row limit of one firewallEventsAdaptive query.
const MAX_WAF_ROWS = 10000;
const MAX_LOG_ROWS = 1000;
const MAX_FILTER_VALUES = 100;
const MAX_FILTER_VALUE_LENGTH = 4096;
const MAX_ANALYTICS_RANGE_SECONDS = 31 * 24 * 60 * 60;
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const DAY_SECONDS = 24 * 60 * 60;
const DEFAULT_RANGE_MS = DAY_SECONDS * 1000;

function isoQueryValue(url: URL, name: string, fallbackMs: number): { iso: string; ms: number } {
  const raw = url.searchParams.get(name);
  const ms = raw === null ? fallbackMs : Date.parse(raw);
  if (!Number.isFinite(ms)) throw new HttpError(400, `invalid '${name}' timestamp`);
  return { iso: new Date(ms).toISOString(), ms };
}

function validateTimeRange(sinceMs: number, untilMs: number): void {
  if (sinceMs >= untilMs) throw new HttpError(400, "'since' must be earlier than 'until'");
  if (untilMs > Date.now() + MAX_FUTURE_SKEW_MS) {
    throw new HttpError(400, "'until' cannot be in the future");
  }
  if ((untilMs - sinceMs) / 1000 > MAX_ANALYTICS_RANGE_SECONDS) {
    throw new HttpError(400, "requested range exceeds 31 days");
  }
}

/** The validated `since`/`until` parameters; the default is the 24 hours before `until` (or now). */
function parseTimeRange(url: URL): { sinceIso: string; untilIso: string } {
  const until = isoQueryValue(url, "until", Date.now());
  const since = isoQueryValue(url, "since", until.ms - DEFAULT_RANGE_MS);
  validateTimeRange(since.ms, until.ms);
  return { sinceIso: since.iso, untilIso: until.iso };
}

function json(data: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(data), {
    ...init,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...(init.headers || {}),
    },
  });
}

function err(status: number, message: string): Response {
  return json({ error: message }, { status });
}

/** An error carrying an HTTP status, so request-validation failures surface as 4xx instead of 500. */
class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * A non-2xx or malformed response from the Cloudflare REST / GraphQL API. Surfaced to the dashboard
 * as 502 (or 429 when Cloudflare rate-limits us) with Cloudflare's own error text, instead of an
 * opaque 500, so that e.g. a missing token permission or an exhausted GraphQL quota is diagnosable.
 */
class UpstreamError extends HttpError {
  constructor(
    readonly upstreamStatus: number,
    message: string,
  ) {
    super(upstreamStatus === 429 ? 429 : 502, message);
  }
}

const MAX_UPSTREAM_MESSAGE_LENGTH = 300;

function upstreamMessages(errors: unknown): string {
  const list = Array.isArray(errors) ? errors : [];
  const text = list
    .map((e) => (e && typeof e === "object" && "message" in e ? String((e as { message: unknown }).message) : ""))
    .filter(Boolean)
    .join("; ");
  return text.length > MAX_UPSTREAM_MESSAGE_LENGTH ? `${text.slice(0, MAX_UPSTREAM_MESSAGE_LENGTH)}…` : text;
}

async function readUpstreamJson<T>(res: Response, api: string): Promise<T> {
  try {
    return (await res.json()) as T;
  } catch (e) {
    // Timeouts must keep propagating so timedFetch can map them to 504.
    if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) throw e;
    throw new UpstreamError(res.status, `Cloudflare ${api} returned a non-JSON response (HTTP ${res.status})`);
  }
}

// Accounts are derived from Worker secrets which cannot change without a redeploy (and a redeploy
// spins up a fresh isolate), so the parsed list is memoized per Env for the isolate's lifetime.
type AccountConfig = { accounts: Account[]; incomplete: string[] };
const accountsCache = new WeakMap<Env, AccountConfig>();

function loadAccounts(env: Env): AccountConfig {
  const cached = accountsCache.get(env);
  if (cached) return cached;

  // Group the CFACC_<ID>_<KIND> secrets by normalized id, reading each value from its ACTUAL key
  // so that secrets defined with lowercase ids are not silently dropped.
  const parts = new Map<string, { label?: string; accountId?: string; token?: string }>();
  for (const key of Object.keys(env)) {
    const m = key.match(/^CFACC_([A-Z0-9_]+)_(LABEL|ACCOUNT|TOKEN)$/i);
    if (!m) continue;
    // Trim: secrets piped in from a shell (`"…" | wrangler secret put`) easily pick up a trailing
    // newline, which would break the Authorization header and the zone-ownership comparison.
    const val = typeof env[key] === "string" ? (env[key] as string).trim() : undefined;
    if (!val) continue;
    const id = m[1].toUpperCase();
    const kind = m[2].toUpperCase();
    const entry = parts.get(id) ?? {};
    if (kind === "LABEL") entry.label = val;
    else if (kind === "ACCOUNT") entry.accountId = val;
    else entry.token = val;
    parts.set(id, entry);
  }

  const accounts: Account[] = [];
  const incomplete: string[] = [];
  for (const [id, p] of parts) {
    if (p.label !== undefined && p.accountId !== undefined && p.token !== undefined) {
      accounts.push({ id: id.toLowerCase(), label: p.label, accountId: p.accountId, token: p.token });
    } else {
      incomplete.push(id);
    }
  }
  accounts.sort((a, b) => a.label.localeCompare(b.label));
  const config = { accounts, incomplete: incomplete.sort() };
  accountsCache.set(env, config);
  return config;
}

function pickAccount(env: Env, url: URL): Account {
  const id = url.searchParams.get("account");
  if (!id) throw new HttpError(400, "missing 'account' query parameter");
  const { accounts, incomplete } = loadAccounts(env);
  if (!accounts.length) {
    throw new HttpError(
      500,
      incomplete.length
        ? `Account(s) ${incomplete.join(", ")} are missing one of LABEL/ACCOUNT/TOKEN secrets`
        : "No accounts configured — set CFACC_<ID>_LABEL, _ACCOUNT, _TOKEN as Worker secrets",
    );
  }
  const acc = accounts.find((a) => a.id === id.toLowerCase());
  if (!acc) throw new HttpError(404, `unknown account '${id}'`);
  return acc;
}

export function parseFilters(url: URL): Filters {
  const zone = requireZone(url);

  const { sinceIso, untilIso } = parseTimeRange(url);

  const multi = (name: string, splitCommas = true) => {
    const v = url.searchParams
      .getAll(name)
      .flatMap((s) => (splitCommas ? s.split(",") : [s]))
      .map((s) => s.trim())
      .filter(Boolean);
    if (v.length > MAX_FILTER_VALUES) {
      throw new HttpError(400, `too many '${name}' filter values`);
    }
    if (v.some((s) => s.length > MAX_FILTER_VALUE_LENGTH)) {
      throw new HttpError(400, `'${name}' filter value is too long`);
    }
    return v.length ? v : undefined;
  };

  const multiInt = (name: string) => {
    const raw = multi(name);
    if (!raw) return undefined;
    const normalized = raw.map((s) => s.replace(/^AS/i, ""));
    if (normalized.some((value) => !/^\d+$/.test(value))) {
      throw new HttpError(400, `invalid '${name}' filter value`);
    }
    const values = normalized.map(Number);
    if (values.some((n) => !Number.isSafeInteger(n) || n < 0 || n > 0xffffffff)) {
      throw new HttpError(400, `invalid '${name}' filter value`);
    }
    return values;
  };

  const rawLimit = url.searchParams.get("limit");
  const limit = rawLimit === null ? 200 : Number(rawLimit);
  if (!Number.isInteger(limit) || limit < 1) throw new HttpError(400, "invalid 'limit' query parameter");

  return {
    zoneTag: zone,
    datetimeGeq: sinceIso,
    datetimeLeq: untilIso,
    action: multi("action"),
    clientCountryName: multi("country")?.map((country) => country.toUpperCase()),
    clientRequestHTTPHost: multi("host"),
    clientRequestPath: multi("path", false),
    ruleId: multi("rule"),
    source: multi("source"),
    clientAsn: multiInt("asn"),
    userAgent: multi("ua", false),
    limit: Math.min(limit, MAX_LOG_ROWS),
  };
}

type RestEnvelope<T> = {
  success?: boolean;
  result: T;
  errors?: unknown;
  result_info?: { page?: number; total_pages?: number };
};

async function cfFetchEnvelope<T>(acc: Account, path: string): Promise<RestEnvelope<T>> {
  return timedFetch(`${CF_API}${path}`, {
    headers: {
      authorization: `Bearer ${acc.token}`,
      "content-type": "application/json",
    },
  }, async (res) => {
    const body = await readUpstreamJson<RestEnvelope<T>>(res, "API");
    if (!res.ok || !body?.success) {
      const detail = upstreamMessages(body?.errors);
      throw new UpstreamError(res.status, `Cloudflare API error (HTTP ${res.status})${detail ? `: ${detail}` : ""}`);
    }
    return body;
  });
}

async function cfFetch<T>(acc: Account, path: string): Promise<T> {
  return (await cfFetchEnvelope<T>(acc, path)).result;
}

async function gql<T>(acc: Account, query: string, variables: Record<string, unknown>): Promise<T> {
  return timedFetch(CF_GRAPHQL, {
    method: "POST",
    headers: {
      authorization: `Bearer ${acc.token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ query, variables }),
  }, async (res) => {
    const body = await readUpstreamJson<{ data?: T; errors?: unknown[] }>(res, "GraphQL API");
    if (!res.ok || body?.errors?.length || !body?.data) {
      const detail = upstreamMessages(body?.errors) || (res.ok ? "response without data" : res.statusText);
      throw new UpstreamError(res.status, `Cloudflare GraphQL error${detail ? `: ${detail}` : ""}`);
    }
    return body.data;
  });
}

/** Queries a single zone (as `$zoneTag`) and returns its node, or undefined when Cloudflare sends none. */
async function gqlZone<T>(
  acc: Account,
  zoneTag: string,
  query: string,
  variables: Record<string, unknown> = {},
): Promise<T | undefined> {
  type Resp = { viewer?: { zones?: T[] } };
  const data = await gql<Resp>(acc, query, { zoneTag, ...variables });
  return data.viewer?.zones?.[0];
}

/** Runs an optional upstream lookup whose failure must not fail the request; the reason is logged. */
async function bestEffort<T>(what: string, fallback: T, load: () => Promise<T>): Promise<T> {
  try {
    return await load();
  } catch (e) {
    console.warn(`${what} unavailable: ${e instanceof Error ? e.message : String(e)}`);
    return fallback;
  }
}

// Cloudflare zone tags are 32 hex characters; the looser charset still rules out path segments such
// as "." or ".." that would otherwise be normalized away inside the REST URL.
const ZONE_TAG_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

function requireZone(url: URL): string {
  const zone = url.searchParams.get("zone");
  if (!zone) throw new HttpError(400, "missing 'zone' query parameter");
  if (!ZONE_TAG_PATTERN.test(zone)) throw new HttpError(400, "invalid 'zone' query parameter");
  return zone;
}

async function assertAccountZone(acc: Account, zone: string): Promise<void> {
  let details: { id: string; account?: { id: string } };
  try {
    details = await cfFetch(acc, `/zones/${encodeURIComponent(zone)}`);
  } catch (e) {
    // Unknown zone, or one the account token cannot read: a client error, not a server failure.
    if (e instanceof UpstreamError && [400, 403, 404].includes(e.upstreamStatus)) {
      throw new HttpError(404, "zone not found or not readable with the selected account's token");
    }
    throw e;
  }
  if (details?.id !== zone || details.account?.id !== acc.accountId) {
    throw new HttpError(403, "zone does not belong to the selected account");
  }
}

// ── Routes ────────────────────────────────────────────────────────────────────

function listAccounts(env: Env): Response {
  // Never an error — an empty list lets the dashboard show its first-run setup hint. Incomplete
  // accounts are named, so that a missing or misspelled secret does not just hide the account.
  const { accounts, incomplete } = loadAccounts(env);
  return json({
    accounts: accounts.map(({ id, label }) => ({ id, label })),
    ...(incomplete.length ? { incomplete } : {}),
  });
}

const ZONES_PER_PAGE = 50;
// Hard stop against a misbehaving upstream that never returns a short page (10 000 zones).
const MAX_ZONE_PAGES = 200;

type Zone = { id: string; name: string; status: string; plan: { name: string } };

async function fetchZonePage(acc: Account, page: number): Promise<{ zones: Zone[]; totalPages?: number }> {
  const { result: zones, result_info: info } = await cfFetchEnvelope<Zone[]>(
    acc,
    `/zones?account.id=${encodeURIComponent(acc.accountId)}&per_page=${ZONES_PER_PAGE}&page=${page}`,
  );
  // A "successful" envelope without a zone array is an upstream fault, not an account without
  // zones: presenting it as an empty list would send the user hunting for missing permissions.
  if (!Array.isArray(zones)) {
    throw new UpstreamError(502, "Cloudflare API returned a zone list without a result array");
  }
  return { zones, totalPages: typeof info?.total_pages === "number" ? info.total_pages : undefined };
}

async function listZones(acc: Account): Promise<Response> {
  const all: Zone[] = [];
  let complete = false;
  let lastPageHadCount = false;
  for (let page = 1; page <= MAX_ZONE_PAGES; page++) {
    const { zones, totalPages } = await fetchZonePage(acc, page);
    all.push(...zones);
    lastPageHadCount = totalPages !== undefined;
    // Prefer Cloudflare's page count (saves a trailing empty request when the zone count is an exact
    // multiple of the page size); fall back to the short-page heuristic when it is absent.
    if (totalPages !== undefined ? page >= totalPages : zones.length < ZONES_PER_PAGE) {
      complete = true;
      break;
    }
  }
  // Without page-count metadata, a full last page cannot tell "exactly at the limit" from "more
  // zones follow". One bounded look-ahead settles it: only an empty next page proves completeness.
  if (!complete && !lastPageHadCount) {
    complete = (await fetchZonePage(acc, MAX_ZONE_PAGES + 1)).zones.length === 0;
  }
  // Never present a truncated list as complete.
  if (!complete) {
    throw new UpstreamError(
      502,
      `account has more than ${MAX_ZONE_PAGES * ZONES_PER_PAGE} zones; the zone list would be incomplete`,
    );
  }
  return json({
    zones: all
      .map((z) => ({ id: z.id, name: z.name, status: z.status, plan: z.plan?.name }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  });
}

async function fetchEvents(acc: Account, f: Filters, limit: number): Promise<WafEvent[]> {
  const query = /* GraphQL */ `
    query Events(
      $zoneTag: String!
      $limit: Int!
      $filter: ZoneFirewallEventsAdaptiveFilter_InputObject
    ) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          firewallEventsAdaptive(
            filter: $filter
            limit: $limit
            orderBy: [datetime_DESC]
          ) {
            datetime
            action
            source
            clientIP
            clientAsn
            clientCountryName
            clientASNDescription
            clientRequestHTTPHost
            clientRequestPath
            clientRequestHTTPMethodName
            userAgent
            ruleId
            rayName
          }
        }
      }
    }
  `;

  const filter: Record<string, unknown> = {
    datetime_geq: f.datetimeGeq,
    datetime_leq: f.datetimeLeq,
  };
  if (f.action?.length) filter.action_in = f.action;
  if (f.clientCountryName?.length) filter.clientCountryName_in = f.clientCountryName;
  if (f.clientRequestHTTPHost?.length) filter.clientRequestHTTPHost_in = f.clientRequestHTTPHost;
  if (f.clientRequestPath?.length) filter.clientRequestPath_in = f.clientRequestPath;
  if (f.ruleId?.length) filter.ruleId_in = f.ruleId;
  if (f.source?.length) filter.source_in = f.source;
  // Cloudflare's schema types this filter as [string!], like the clientAsn output field.
  if (f.clientAsn?.length) filter.clientAsn_in = f.clientAsn.map(String);
  if (f.userAgent?.length) filter.userAgent_in = f.userAgent;

  type Resp = { firewallEventsAdaptive?: WafEvent[] };
  const zone = await gqlZone<Resp>(acc, f.zoneTag, query, { limit, filter });
  return zone?.firewallEventsAdaptive ?? [];
}

// Cache TTL for fetched events in the Worker Cache API. Short TTL keeps the data
// reasonably fresh while making rapid facet-toggle UX instant.
const EVENTS_CACHE_TTL_SECONDS = 300;
const accountScopes = new WeakMap<Account, Promise<string>>();
type CacheState = "HIT" | "MISS" | "BYPASS";

function accountCacheScope(acc: Account): Promise<string> {
  let scope = accountScopes.get(acc);
  if (!scope) {
    scope = crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify([acc.accountId, acc.token])))
      .then((digest) => Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join(""));
    accountScopes.set(acc, scope);
  }
  return scope;
}

/**
 * Cached per account credentials, zone and the REQUESTED time range. The range Cloudflare is really
 * asked for may be clamped to a retention limit that moves with every second, so it has to be part of
 * the cached value: as a key it would never match again.
 */
async function cachedAnalytics<T>(
  acc: Account,
  kind: string,
  params: Record<string, string>,
  load: () => Promise<T>,
): Promise<{ value: T; cacheState: CacheState }> {
  const keyUrl = new URL(`https://waf-cache.internal/v3/${kind}`);
  keyUrl.search = new URLSearchParams({
    account: acc.accountId,
    scope: await accountCacheScope(acc),
    ...params,
  }).toString();
  const cacheKey = new Request(keyUrl.toString(), { method: "GET" });
  let cache: Cache | undefined;
  try {
    cache = typeof caches === "undefined" ? undefined : (caches as unknown as { default?: Cache }).default;
    const hit = await cache?.match(cacheKey);
    if (hit) return { value: await hit.json() as T, cacheState: "HIT" };
  } catch {
    cache = undefined;
  }

  const value = await load();
  if (!cache) return { value, cacheState: "BYPASS" };
  try {
    await cache.put(cacheKey, new Response(JSON.stringify(value), {
      headers: { "content-type": "application/json", "cache-control": `public, max-age=${EVENTS_CACHE_TTL_SECONDS}` },
    }));
    return { value, cacheState: "MISS" };
  } catch {
    return { value, cacheState: "BYPASS" };
  }
}

type WafSample = { events: WafEvent[]; range: WafRangeInfo };

// Raw rows for the outer WAF query (zone + time + action + source).
function cachedWafSample(acc: Account, f: Filters): Promise<{ value: WafSample; cacheState: CacheState }> {
  const params = {
    zone: f.zoneTag,
    from: f.datetimeGeq,
    to: f.datetimeLeq,
    action: (f.action ?? []).slice().sort().join(","),
    source: (f.source ?? []).slice().sort().join(","),
    limit: String(MAX_WAF_ROWS),
  };
  return cachedAnalytics(acc, "waf-sample", params, async () => {
    const { filters, range } = await clampWafFilters(acc, f);
    return { events: await fetchEvents(acc, filters, MAX_WAF_ROWS), range };
  });
}

async function getEvents(acc: Account, f: Filters): Promise<Response> {
  const { filters, range } = await clampWafFilters(acc, f);
  return json({ events: await fetchEvents(acc, filters, f.limit), range });
}

const CSV_COLUMNS: (keyof WafEvent)[] = [
  "datetime",
  "action",
  "source",
  "clientIP",
  "clientAsn",
  "clientCountryName",
  "clientASNDescription",
  "clientRequestHTTPHost",
  "clientRequestPath",
  "clientRequestHTTPMethodName",
  "userAgent",
  "ruleId",
  "rayName",
];

function csvEscape(v: unknown): string {
  if (v === null || v === undefined) return "";
  const s = String(v);
  // Prefix formula-trigger chars to prevent CSV injection in Excel/Sheets.
  const safe = /^[=+\-@\t\r\n]/.test(s) ? `'${s}` : s;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

async function exportCsv(acc: Account, f: Filters): Promise<Response> {
  const { filters, range } = await clampWafFilters(acc, f);
  const events = await fetchEvents(acc, filters, MAX_WAF_ROWS);
  const lines = [CSV_COLUMNS.join(",")];
  for (const e of events) {
    lines.push(CSV_COLUMNS.map((column) => csvEscape(e[column])).join(","));
  }
  // UTF-8 BOM so Excel opens it with correct encoding.
  const body = "\uFEFF" + lines.join("\r\n") + "\r\n";
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const safeZone = f.zoneTag.replace(/[^a-zA-Z0-9]/g, "").slice(0, 8) || "zone";
  const filename = `waf-${acc.id}-${safeZone}-${stamp}.csv`;
  return new Response(body, {
    headers: {
      "content-type": "text/csv; charset=utf-8",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-event-count": String(events.length),
      "x-truncated": events.length >= MAX_WAF_ROWS ? "1" : "0",
      "x-range-clamped": range.clamped ? "1" : "0",
      "x-effective-range-seconds": String(range.effectiveSeconds),
    },
  });
}

// Label for rows where Cloudflare reports no value (e.g. a request without a User-Agent header).
const UNKNOWN_KEY = "(unknown)";

type Counts = Map<string, number>;
type Facet = { selected: Set<string> | null; valueOf: (e: WafEvent) => string; counts: Counts };

/** Counts by the reported key, so that a missing value and a literal "(unknown)" share one row. */
function increment(counts: Counts, value: string): void {
  const key = value || UNKNOWN_KEY;
  counts.set(key, (counts.get(key) ?? 0) + 1);
}

function topCounts(counts: Counts, limit = Infinity): { key: string; count: number }[] {
  return [...counts]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

function createFacet(selected: (string | number)[] | undefined, valueOf: Facet["valueOf"]): Facet {
  return { selected: selected?.length ? new Set(selected.map(String)) : null, valueOf, counts: new Map() };
}

/**
 * Returns the events that pass every facet filter and counts the values of each facet in one pass.
 * A facet ignores its own filter so that its other options stay visible: an event rejected by exactly
 * one facet therefore still counts there, and only there.
 */
function applyFacets(events: WafEvent[], facets: Facet[]): WafEvent[] {
  return events.filter((e) => {
    const rejecting = facets.filter((facet) => facet.selected && !facet.selected.has(facet.valueOf(e)));
    if (rejecting.length === 0) for (const facet of facets) increment(facet.counts, facet.valueOf(e));
    else if (rejecting.length === 1) increment(rejecting[0].counts, rejecting[0].valueOf(e));
    return rejecting.length === 0;
  });
}

async function getSummary(acc: Account, f: Filters): Promise<Response> {
  // Note: on the Free tier `firewallEventsAdaptiveGroups` is NOT available (requires Pro+).
  // So we fetch raw events (up to the hard row limit) and aggregate them here in the Worker.
  //
  // Drill-down facets (country, host, path, rule, asn, ua) are applied in JS, so that each
  // facet table can show all options even when one of them is an active filter
  // (typical facet-search UX: selecting a value in one facet must not erase the other options
  // in the same facet). Server-side we filter only by action, source, zone, datetime — those
  // do not have drill-down UI.
  //
  // Cache: the outer fetch (zone+time+action+source) is cached in the Worker Cache API.
  // A facet toggle = identical outer fetch → cache HIT → the CF GraphQL roundtrip
  // (typically 500–2000 ms) is skipped.
  const outerFilters: Filters = {
    zoneTag: f.zoneTag,
    datetimeGeq: f.datetimeGeq,
    datetimeLeq: f.datetimeLeq,
    action: f.action,
    source: f.source,
    limit: f.limit,
  };
  const { value: { events, range }, cacheState } = await cachedWafSample(acc, outerFilters);

  const facets = {
    country: createFacet(f.clientCountryName, (e) => e.clientCountryName ?? ""),
    host: createFacet(f.clientRequestHTTPHost, (e) => e.clientRequestHTTPHost ?? ""),
    path: createFacet(f.clientRequestPath, (e) => e.clientRequestPath ?? ""),
    rule: createFacet(f.ruleId, (e) => e.ruleId ?? ""),
    asn: createFacet(f.clientAsn, (e) => String(e.clientAsn || 0)),
    ua: createFacet(f.userAgent, (e) => e.userAgent ?? ""),
  };
  const filtered = applyFacets(events, Object.values(facets));

  const asnLabels = new Map<string, string>();
  for (const e of events) {
    const asn = facets.asn.valueOf(e);
    if (e.clientASNDescription && !asnLabels.has(asn)) asnLabels.set(asn, e.clientASNDescription);
  }

  const actions: Counts = new Map();
  const sources: Counts = new Map();
  const hourly = new Map<string, Counts>(); // hour → action → count
  for (const e of filtered) {
    increment(actions, e.action ?? "");
    increment(sources, e.source ?? "");
    if (typeof e.datetime !== "string") continue;
    const hour = e.datetime.slice(0, 13) + ":00:00Z";
    let counts = hourly.get(hour);
    if (!counts) hourly.set(hour, (counts = new Map()));
    increment(counts, e.action ?? "");
  }
  const series = [...hourly]
    .sort(([a], [b]) => a.localeCompare(b))
    .flatMap(([hour, counts]) =>
      [...counts].map(([action, count]) => ({ hour, action, count })));

  const rowLimitReached = events.length >= MAX_WAF_ROWS;
  return json(
    {
      byAction: topCounts(actions),
      byCountry: topCounts(facets.country.counts, 50),
      byHost: topCounts(facets.host.counts, 50),
      byPath: topCounts(facets.path.counts, 50),
      bySource: topCounts(sources),
      byRule: topCounts(facets.rule.counts, 50),
      byAsn: topCounts(facets.asn.counts, 50)
        .map(({ key, count }) => ({ key, label: asnLabels.get(key) ?? UNKNOWN_KEY, count })),
      byUserAgent: topCounts(facets.ua.counts, 50),
      series,
      events: filtered.slice(0, 500),
      sampledRows: events.length,
      matchedSampledRows: filtered.length,
      sampling: {
        dataset: "firewallEventsAdaptive",
        adaptive: true,
        rowLimitReached,
      },
      // Backward-compatible aliases; these are row counts, never estimated event totals.
      totalSampled: events.length,
      totalMatched: filtered.length,
      truncated: rowLimitReached,
      range,
      cache: cacheState,
    },
    { headers: { "x-cache": cacheState } },
  );
}

// ── HTTP traffic analytics (httpRequestsAdaptiveGroups) ─────────────────────────
// Unlike firewallEventsAdaptiveGroups (Pro+), httpRequestsAdaptiveGroups supports server-side
// aggregation on the Free plan — so here we let Cloudflare do the grouping and only assemble the
// chart-ready shape, instead of pulling raw events and counting in JS.
//
// Numbers are scoped to eyeball requests (requestSource: eyeball) to match Cloudflare's HTTP Traffic
// dashboard. For the *Groups* datasets Cloudflare already returns count/sum extrapolated to the true
// estimate, so we use them as-is — multiplying by sampleInterval would double-count and inflate
// wide-window queries (where sampling kicks in) by the sample factor, which is exactly what made a
// 24 h view show ~10x the real numbers (and vary every time the sampling rate changed).

type HttpRange = { zoneTag: string; sinceIso: string; untilIso: string };

export function parseHttpRange(url: URL): HttpRange {
  return { zoneTag: requireZone(url), ...parseTimeRange(url) };
}

// Time + zone filter as a GraphQL object literal. Values are normalized ISO strings (see above).
// requestSource: eyeball limits to real end-user requests (excludes Worker sub-requests etc.) — the
// same scoping Cloudflare's HTTP Traffic dashboard uses, so the totals line up with it.
const httpFilter = (r: HttpRange) =>
  `{ datetime_geq: "${r.sinceIso}", datetime_leq: "${r.untilIso}", requestSource: eyeball }`;

type HttpGroup = { key: string; requests: number; bytes: number };

function toHttpGroups(groups: any[] | undefined, dimension: string): HttpGroup[] {
  return (groups ?? [])
    .map((g) => ({
      key: String(g.dimensions?.[dimension] ?? ""),
      requests: Math.round(g.count ?? 0),
      bytes: Math.round(g.sum?.edgeResponseBytes ?? 0),
    }))
    .filter((g) => g.key !== "");
}

/**
 * One breakdown (group-by single dimension). Best-effort: a dimension that is unavailable on the plan
 * degrades to an empty array instead of failing the whole request, so the core breakdowns keep working.
 */
function httpGroupBy(acc: Account, r: HttpRange, dimension: string, limit: number): Promise<HttpGroup[]> {
  const query = /* GraphQL */ `
    query HttpGroup($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          g: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: ${limit}, orderBy: [count_DESC]) {
            count
            sum { edgeResponseBytes }
            dimensions { ${dimension} }
          }
        }
      }
    }
  `;
  return bestEffort(`HTTP breakdown ${dimension}`, [], async () => {
    const zone = await gqlZone<{ g?: any[] }>(acc, r.zoneTag, query);
    return toHttpGroups(zone?.g, dimension);
  });
}

type HttpSeriesPoint = { t: string; requests: number; bytes: number; visits: number };

type HttpCore = {
  series: HttpSeriesPoint[];
  byCountry: HttpGroup[];
  byStatus: HttpGroup[];
  byHost: HttpGroup[];
  byPath: HttpGroup[];
};

async function httpCore(acc: Account, r: HttpRange, timeDim: string): Promise<HttpCore> {
  const query = /* GraphQL */ `
    query HttpCore($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          series: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 5000, orderBy: [${timeDim}_ASC]) {
            count
            sum { edgeResponseBytes visits }
            dimensions { ${timeDim} }
          }
          country: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 50, orderBy: [count_DESC]) {
            count
            sum { edgeResponseBytes }
            dimensions { clientCountryName }
          }
          status: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 50, orderBy: [count_DESC]) {
            count
            dimensions { edgeResponseStatus }
          }
          host: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 30, orderBy: [count_DESC]) {
            count
            sum { edgeResponseBytes }
            dimensions { clientRequestHTTPHost }
          }
          path: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 50, orderBy: [count_DESC]) {
            count
            sum { edgeResponseBytes }
            dimensions { clientRequestPath }
          }
        }
      }
    }
  `;
  type Resp = { series?: any[]; country?: any[]; status?: any[]; host?: any[]; path?: any[] };
  const zone = await gqlZone<Resp>(acc, r.zoneTag, query);
  return {
    series: (zone?.series ?? []).map((g) => ({
      t: g.dimensions?.[timeDim] as string,
      requests: Math.round(g.count ?? 0),
      bytes: Math.round(g.sum?.edgeResponseBytes ?? 0),
      visits: Math.round(g.sum?.visits ?? 0),
    })),
    byCountry: toHttpGroups(zone?.country, "clientCountryName"),
    byStatus: toHttpGroups(zone?.status, "edgeResponseStatus"),
    byHost: toHttpGroups(zone?.host, "clientRequestHTTPHost"),
    byPath: toHttpGroups(zone?.path, "clientRequestPath"),
  };
}

type HttpPerf = {
  ttfbMs: number | null;
  originMs: number | null;
  series: { t: string; ttfbMs: number | null; originMs: number | null }[];
} | null;

/**
 * Edge/origin timing over time. These avg fields are not available on every plan/dataset version,
 * so the whole thing is best-effort: any failure returns null and the UI simply hides the panel.
 */
function httpPerf(acc: Account, r: HttpRange, timeDim: string): Promise<HttpPerf> {
  const query = /* GraphQL */ `
    query HttpPerf($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          series: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 5000, orderBy: [${timeDim}_ASC]) {
            avg { edgeTimeToFirstByteMs originResponseDurationMs }
            dimensions { ${timeDim} }
          }
          overall: httpRequestsAdaptiveGroups(filter: ${httpFilter(r)}, limit: 1) {
            avg { edgeTimeToFirstByteMs originResponseDurationMs }
          }
        }
      }
    }
  `;
  return bestEffort("HTTP performance", null, async () => {
    const zone = await gqlZone<{ series?: any[]; overall?: any[] }>(acc, r.zoneTag, query);
    const series = (zone?.series ?? []).map((g) => ({
      t: g.dimensions?.[timeDim] as string,
      ttfbMs: (g.avg?.edgeTimeToFirstByteMs ?? null) as number | null,
      originMs: (g.avg?.originResponseDurationMs ?? null) as number | null,
    }));
    const overall = zone?.overall?.[0]?.avg;
    if (!series.length && !overall) return null;
    return {
      ttfbMs: (overall?.edgeTimeToFirstByteMs ?? null) as number | null,
      originMs: (overall?.originResponseDurationMs ?? null) as number | null,
      series,
    };
  });
}

// cacheStatus dimension values that count as "served from cache" for the cached-% KPI.
const CACHED_STATUSES = new Set(["hit", "stale", "revalidated", "updating"]);

type HttpLimits = {
  adaptive: DatasetWindow;
  hourly: DatasetWindow;
  daily: DatasetWindow;
  adaptiveMaxSeconds: number;
  hourlyMaxSeconds: number;
  dailyMaxSeconds: number;
  maxRangeSeconds: number;
};

type DatasetLimit = { notOlderThan?: number; maxDuration?: number } | null | undefined;
type DatasetWindow = {
  notOlderThanSeconds: number;
  maxDurationSeconds: number;
  maxRangeSeconds: number;
};
type LimitsCacheEntry<T> = { value: T; expiresAt: number };
const SETTINGS_CACHE_TTL_MS = 5 * 60 * 1000;
const SETTINGS_FAILURE_TTL_MS = 30 * 1000;
const httpLimitsCache = new Map<string, LimitsCacheEntry<HttpLimits>>();

/**
 * Per-zone dataset limits, memoized in the isolate. `load` returns null when Cloudflare reports no
 * usable limit; that and any lookup failure yield `fallback`, kept only briefly so it is retried soon.
 */
async function cachedLimits<T>(
  cache: Map<string, LimitsCacheEntry<T>>,
  acc: Account,
  zone: string,
  fallback: T,
  load: () => Promise<T | null>,
): Promise<T> {
  const cacheKey = `${await accountCacheScope(acc)}:${zone}`;
  const cached = cache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) return cached.value;
  const loaded = await bestEffort<T | null>("Dataset limits", null, load);
  const value = loaded ?? fallback;
  cache.set(cacheKey, { value, expiresAt: Date.now() + (loaded ? SETTINGS_CACHE_TTL_MS : SETTINGS_FAILURE_TTL_MS) });
  return value;
}

function datasetWindow(setting: DatasetLimit): DatasetWindow {
  const notOlderThanSeconds = Number(setting?.notOlderThan) || 0;
  const maxDurationSeconds = Number(setting?.maxDuration) || 0;
  const candidates = [notOlderThanSeconds, maxDurationSeconds].filter((value) => value > 0);
  const maxRangeSeconds = candidates.length ? Math.min(...candidates) : 0;
  return {
    notOlderThanSeconds: notOlderThanSeconds || maxRangeSeconds,
    maxDurationSeconds: maxDurationSeconds || maxRangeSeconds,
    maxRangeSeconds,
  };
}

function fallbackDatasetWindow(seconds: number): DatasetWindow {
  return { notOlderThanSeconds: seconds, maxDurationSeconds: seconds, maxRangeSeconds: seconds };
}

function httpLimits(adaptive: DatasetWindow, hourly: DatasetWindow, daily: DatasetWindow): HttpLimits {
  return {
    adaptive,
    hourly,
    daily,
    adaptiveMaxSeconds: adaptive.maxRangeSeconds,
    hourlyMaxSeconds: hourly.maxRangeSeconds,
    dailyMaxSeconds: daily.maxRangeSeconds,
    maxRangeSeconds: Math.max(adaptive.maxRangeSeconds, hourly.maxRangeSeconds, daily.maxRangeSeconds),
  };
}

const NO_WINDOW = fallbackDatasetWindow(0);
const NO_HTTP_LIMITS = httpLimits(NO_WINDOW, NO_WINDOW, NO_WINDOW);

// Per-zone/plan limits from the GraphQL Settings node, for the THREE datasets we read HTTP traffic
// from, in increasing range / decreasing resolution: fine-grained `httpRequestsAdaptiveGroups` (short
// window, full breakdowns), the hourly roll-up `httpRequests1hGroups`, and the daily roll-up
// `httpRequests1dGroups` (retained longest — what powers Cloudflare's 30-day views). The per-dataset
// limits decide where we switch datasets; maxRangeSeconds (the largest) is how far back the range
// dropdown may offer. Best-effort: zeros on failure.
function httpLimitsSeconds(acc: Account, zone: string): Promise<HttpLimits> {
  const query = /* GraphQL */ `
    query HttpSettings($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          settings {
            httpRequestsAdaptiveGroups { notOlderThan maxDuration }
            httpRequests1hGroups { notOlderThan maxDuration }
            httpRequests1dGroups { notOlderThan maxDuration }
          }
        }
      }
    }
  `;
  type Resp = {
    settings?: {
      httpRequestsAdaptiveGroups?: DatasetLimit;
      httpRequests1hGroups?: DatasetLimit;
      httpRequests1dGroups?: DatasetLimit;
    };
  };
  return cachedLimits(httpLimitsCache, acc, zone, NO_HTTP_LIMITS, async () => {
    const settings = (await gqlZone<Resp>(acc, zone, query))?.settings;
    const limits = httpLimits(
      datasetWindow(settings?.httpRequestsAdaptiveGroups),
      datasetWindow(settings?.httpRequests1hGroups),
      datasetWindow(settings?.httpRequests1dGroups),
    );
    return limits.maxRangeSeconds > 0 ? limits : null;
  });
}

type WafLimit = DatasetWindow & { source: "cloudflare" | "fallback" };
type WafRangeInfo = {
  requestedSeconds: number;
  effectiveSeconds: number;
  effectiveSince: string;
  effectiveUntil: string;
  clamped: boolean;
  maxRangeSeconds: number;
  limitSource: WafLimit["source"];
};
// Keeps the requested range unchanged when Settings is unavailable; upstream remains the authority.
const WAF_FALLBACK_LIMIT: WafLimit = { ...fallbackDatasetWindow(MAX_ANALYTICS_RANGE_SECONDS), source: "fallback" };
const wafLimitsCache = new Map<string, LimitsCacheEntry<WafLimit>>();

function wafLimitSeconds(acc: Account, zone: string): Promise<WafLimit> {
  const query = /* GraphQL */ `
    query WafSettings($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          settings { firewallEventsAdaptive { notOlderThan maxDuration } }
        }
      }
    }
  `;
  type Resp = { settings?: { firewallEventsAdaptive?: DatasetLimit } };
  return cachedLimits(wafLimitsCache, acc, zone, WAF_FALLBACK_LIMIT, async () => {
    const window = datasetWindow((await gqlZone<Resp>(acc, zone, query))?.settings?.firewallEventsAdaptive);
    return window.maxRangeSeconds > 0 ? { ...window, source: "cloudflare" } : null;
  });
}

// The browser anchors a range to its own clock, so by the time a request for exactly the retention
// limit is evaluated here, its start is already slightly too old. Up to this much is treated as drift:
// the query is still cut to what Cloudflare allows, but it is not reported as a shortened range.
const RETENTION_BOUNDARY_TOLERANCE_MS = 60_000;

/** Start of the longest part of the range that the dataset allows to be queried. */
function clampSince(sinceMs: number, untilMs: number, window: DatasetWindow): { sinceMs: number; clamped: boolean } {
  const earliestMs = Math.max(
    Date.now() - window.notOlderThanSeconds * 1000,
    untilMs - window.maxDurationSeconds * 1000,
  );
  return {
    sinceMs: Math.max(sinceMs, earliestMs),
    clamped: earliestMs - sinceMs > RETENTION_BOUNDARY_TOLERANCE_MS,
  };
}

async function clampWafFilters(
  acc: Account,
  filters: Filters,
): Promise<{ filters: Filters; range: WafRangeInfo }> {
  const limit = await wafLimitSeconds(acc, filters.zoneTag);
  const untilMs = Date.parse(filters.datetimeLeq);
  const requestedSinceMs = Date.parse(filters.datetimeGeq);
  let effective = { sinceMs: requestedSinceMs, clamped: false };
  if (limit.source === "cloudflare") {
    if (untilMs <= Date.now() - limit.notOlderThanSeconds * 1000) {
      throw new HttpError(400, "requested WAF range is outside retained data");
    }
    effective = clampSince(requestedSinceMs, untilMs, limit);
  }
  const effectiveSince = new Date(effective.sinceMs).toISOString();
  return {
    filters: { ...filters, datetimeGeq: effectiveSince },
    range: {
      requestedSeconds: Math.round((untilMs - requestedSinceMs) / 1000),
      effectiveSeconds: Math.round((untilMs - effective.sinceMs) / 1000),
      effectiveSince,
      effectiveUntil: filters.datetimeLeq,
      clamped: effective.clamped,
      maxRangeSeconds: limit.maxRangeSeconds,
      limitSource: limit.source,
    },
  };
}

// Defaults when Settings is unavailable: adaptive ~24 h, hourly roll-up ~3 d, daily roll-up ~30 d.
const HTTP_ADAPTIVE_FALLBACK_SECONDS = 24 * 60 * 60;
const HTTP_HOURLY_FALLBACK_SECONDS = 3 * 24 * 60 * 60;
const HTTP_DAILY_FALLBACK_SECONDS = 30 * 24 * 60 * 60;

export function alignDailyRange(r: HttpRange, effectiveSeconds: number): { range: HttpRange; calendarDays: number } {
  const calendarDays = Math.max(1, Math.ceil(effectiveSeconds / DAY_SECONDS));
  const endDayMs = Date.parse(`${r.untilIso.slice(0, 10)}T00:00:00.000Z`);
  const startDayMs = endDayMs - (calendarDays - 1) * DAY_SECONDS * 1000;
  return {
    range: { ...r, sinceIso: new Date(startDayMs).toISOString() },
    calendarDays,
  };
}

/** Start of the last hour that begins before `untilMs`. */
function lastHourStartMs(untilMs: number): number {
  return (Math.ceil(untilMs / HOUR_MS) - 1) * HOUR_MS;
}

/**
 * Hourly roll-up rows are keyed by the start of their hour, so a query returns only the hours that
 * START inside the range. Moving the start to the first such hour keeps the reported range and chart
 * axis in line with the data, instead of showing a misleading zero for a skipped partial hour. A range
 * that contains no full hour start falls back to the hour it lies in.
 */
export function alignHourlyRange(r: HttpRange): HttpRange {
  const firstHourMs = Math.ceil(Date.parse(r.sinceIso) / HOUR_MS) * HOUR_MS;
  return { ...r, sinceIso: new Date(Math.min(firstHourMs, lastHourStartMs(Date.parse(r.untilIso)))).toISOString() };
}

// Dispatcher: pick the dataset by how wide the requested window is, mirroring how Cloudflare's own
// dashboard switches resolution. Up to the adaptive limit → httpRequestsAdaptiveGroups (fine-grained,
// eyeball-scoped, every breakdown incl. paths & performance); up to the hourly roll-up's limit →
// httpRequests1hGroups (hourly); beyond that → httpRequests1dGroups (daily, retained longest, ~30 d).
// The window is clamped to whatever the chosen dataset allows, so a too-wide request returns the
// longest available slice + a note.
async function buildHttpStats(acc: Account, r: HttpRange) {
  const limits = await httpLimitsSeconds(acc, r.zoneTag);
  const adaptive = limits.adaptive.maxRangeSeconds > 0
    ? limits.adaptive
    : fallbackDatasetWindow(HTTP_ADAPTIVE_FALLBACK_SECONDS);
  const hourly = limits.hourly.maxRangeSeconds > 0
    ? limits.hourly
    : fallbackDatasetWindow(HTTP_HOURLY_FALLBACK_SECONDS);
  const daily = limits.daily.maxRangeSeconds > 0
    ? limits.daily
    : fallbackDatasetWindow(HTTP_DAILY_FALLBACK_SECONDS);
  const maxRangeSeconds =
    limits.maxRangeSeconds > 0
      ? limits.maxRangeSeconds
      : Math.max(adaptive.maxRangeSeconds, hourly.maxRangeSeconds, daily.maxRangeSeconds);

  const untilMs = Date.parse(r.untilIso);
  const sinceMs = Date.parse(r.sinceIso);
  const requestedSeconds = Math.round((untilMs - sinceMs) / 1000);
  const nowMs = Date.now();
  const candidates: { tier: "adaptive" | "hourly" | "daily"; window: DatasetWindow }[] = [
    { tier: "adaptive", window: adaptive },
    { tier: "hourly", window: hourly },
    { tier: "daily", window: daily },
  ];
  // Datasets that still retain at least the end of the range. For the hourly roll-up that is the start
  // of its last hour, because an hour is either returned as a whole or not at all.
  const eligible = candidates.filter(({ tier, window }) =>
    (tier === "hourly" ? lastHourStartMs(untilMs) : untilMs) > nowMs - window.notOlderThanSeconds * 1000);
  const selected =
    eligible.find(({ window }) =>
      requestedSeconds <= window.maxDurationSeconds &&
      sinceMs >= nowMs - window.notOlderThanSeconds * 1000 - RETENTION_BOUNDARY_TOLERANCE_MS) ??
    eligible.sort((a, b) => b.window.notOlderThanSeconds - a.window.notOlderThanSeconds)[0];
  if (!selected) throw new HttpError(400, "requested HTTP range is outside retained data");

  const { tier } = selected;
  const effective = clampSince(sinceMs, untilMs, selected.window);
  const { clamped } = effective;
  r = { ...r, sinceIso: new Date(effective.sinceMs).toISOString() };
  let effectiveSeconds = Math.round((untilMs - effective.sinceMs) / 1000);
  let calendarDays: number | null = null;
  if (tier === "daily") {
    const aligned = alignDailyRange(r, effectiveSeconds);
    r = aligned.range;
    calendarDays = aligned.calendarDays;
    effectiveSeconds = calendarDays * DAY_SECONDS;
  } else if (tier === "hourly") {
    r = alignHourlyRange(r);
    effectiveSeconds = Math.round((untilMs - Date.parse(r.sinceIso)) / 1000);
  }

  const body =
    tier === "adaptive"
      ? await buildHttpStatsAdaptive(acc, r, hourly)
      : await buildHttpStatsRollup(acc, r, tier === "hourly" ? HOURLY_ROLLUP : DAILY_ROLLUP);
  return {
    ...body,
    dataset: tier,
    range: {
      requestedSeconds,
      effectiveSeconds,
      clamped,
      maxRangeSeconds,
      calendarDays,
      effectiveSince: r.sinceIso,
      effectiveUntil: r.untilIso,
    },
  };
}

// Short windows: fine-grained adaptive dataset, scoped to eyeball, with every breakdown.
async function buildHttpStatsAdaptive(acc: Account, r: HttpRange, hourly: DatasetWindow) {
  // Minute resolution for short windows, hourly otherwise — both are always-available time dimensions.
  const hours = (Date.parse(r.untilIso) - Date.parse(r.sinceIso)) / 3_600_000;
  const timeDim = hours <= 2 ? "datetimeMinute" : "datetimeHour";

  // The content-type roll-up has whole-hour resolution. Include the hour in which the range starts:
  // skipping it would leave a one-hour range with only the minutes since the last full hour.
  const firstHourMs = Math.floor(Date.parse(r.sinceIso) / HOUR_MS) * HOUR_MS;
  const contentTypeRange = {
    ...r,
    sinceIso: new Date(clampSince(firstHourMs, Date.parse(r.untilIso), hourly).sinceMs).toISOString(),
  };

  // Core breakdowns must succeed (they back the primary charts); the rest are best-effort.
  const [core, byContentType, byHttpVersion, byCacheStatus, perf] = await Promise.all([
    httpCore(acc, r, timeDim),
    // Grouping httpRequestsAdaptiveGroups by content type returned no data in practice, so it comes
    // from the roll-up `contentTypeMap`, the same source as Cloudflare's own dashboard.
    rollupMap(acc, contentTypeRange, HOURLY_ROLLUP, "contentTypeMap", "edgeResponseContentTypeName", 30),
    httpGroupBy(acc, r, "clientRequestHTTPProtocol", 20),
    httpGroupBy(acc, r, "cacheStatus", 20),
    httpPerf(acc, r, timeDim),
  ]);
  const { series, byCountry, byStatus, byHost, byPath } = core;

  const totals = series.reduce(
    (a, s) => {
      a.requests += s.requests;
      a.bytes += s.bytes;
      a.visits += s.visits;
      return a;
    },
    { requests: 0, bytes: 0, visits: 0 },
  );

  let cachedPct: number | null = null;
  if (byCacheStatus.length) {
    const all = byCacheStatus.reduce((s, x) => s + x.requests, 0);
    const cached = byCacheStatus
      .filter((x) => CACHED_STATUSES.has(x.key.toLowerCase()))
      .reduce((s, x) => s + x.requests, 0);
    cachedPct = all ? (cached / all) * 100 : null;
  }

  return {
    timeDim,
    series,
    byCountry,
    byStatus,
    byHost,
    byPath,
    byContentType,
    byHttpVersion,
    byCacheStatus,
    perf,
    totals: { ...totals, uniqueIps: null, cachedPct },
  };
}

// Roll-up datasets (httpRequests1hGroups hourly, httpRequests1dGroups daily). `count` is N/A on
// roll-up tables, so requests come from sum.requests and breakdowns from the pre-aggregated *Map
// fields. Per-path / per-host / performance aren't in the roll-up, so those return empty (the UI
// hides those panels). Each dataset has one time dimension, which is also its filter key; the daily
// one is a Date (YYYY-MM-DD), not a DateTime.
type Rollup = { dataset: string; timeDim: "datetime" | "date" };
const HOURLY_ROLLUP: Rollup = { dataset: "httpRequests1hGroups", timeDim: "datetime" };
const DAILY_ROLLUP: Rollup = { dataset: "httpRequests1dGroups", timeDim: "date" };

const rollupFilter = (r: HttpRange, { timeDim }: Rollup) => {
  const v = (iso: string) => (timeDim === "date" ? iso.slice(0, 10) : iso);
  return `{ ${timeDim}_geq: "${v(r.sinceIso)}", ${timeDim}_leq: "${v(r.untilIso)}" }`;
};

// One pre-aggregated breakdown map (e.g. countryMap) summed across all timeslots. Best-effort — a
// failure returns [] so the rest of the view keeps working.
function rollupMap(
  acc: Account,
  r: HttpRange,
  rollup: Rollup,
  mapNode: string,
  keyField: string,
  limit: number,
): Promise<HttpGroup[]> {
  const query = /* GraphQL */ `
    query RollupMap($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          g: ${rollup.dataset}(filter: ${rollupFilter(r, rollup)}, limit: 1000) {
            sum { ${mapNode} { ${keyField} requests } }
          }
        }
      }
    }
  `;
  return bestEffort(`HTTP roll-up ${mapNode}`, [], async () => {
    const zone = await gqlZone<{ g?: any[] }>(acc, r.zoneTag, query);
    const m = new Map<string, number>();
    for (const g of zone?.g ?? []) {
      for (const e of (g.sum?.[mapNode] ?? []) as any[]) {
        const k = String(e?.[keyField] ?? "");
        if (k === "") continue;
        m.set(k, (m.get(k) ?? 0) + (Number(e?.requests) || 0));
      }
    }
    return [...m.entries()]
      .map(([key, requests]) => ({ key, requests, bytes: 0 }))
      .sort((a, b) => b.requests - a.requests)
      .slice(0, limit);
  });
}

async function rollupSeries(acc: Account, r: HttpRange, rollup: Rollup) {
  const { dataset, timeDim } = rollup;
  const query = /* GraphQL */ `
    query RollupSeries($zoneTag: String!) {
      viewer {
        zones(filter: { zoneTag: $zoneTag }) {
          series: ${dataset}(filter: ${rollupFilter(r, rollup)}, limit: 1000, orderBy: [${timeDim}_ASC]) {
            dimensions { ${timeDim} }
            sum { requests bytes cachedRequests }
          }
          total: ${dataset}(filter: ${rollupFilter(r, rollup)}, limit: 1) {
            uniq { uniques }
          }
        }
      }
    }
  `;
  const zone = await gqlZone<{ series?: any[]; total?: any[] }>(acc, r.zoneTag, query);
  const uniques = zone?.total?.[0]?.uniq?.uniques;
  return {
    uniqueIps: uniques == null ? null : Number(uniques) || 0,
    points: (zone?.series ?? []).map((g) => ({
      t: g.dimensions?.[timeDim] as string,
      requests: Number(g.sum?.requests) || 0,
      bytes: Number(g.sum?.bytes) || 0,
      cached: Number(g.sum?.cachedRequests) || 0,
    })),
  };
}

async function buildHttpStatsRollup(acc: Account, r: HttpRange, rollup: Rollup) {
  // The series must succeed (it backs the KPIs and the primary chart); the breakdowns are best-effort.
  const [{ points, uniqueIps }, byCountry, byStatus, byContentType, byHttpVersion] = await Promise.all([
    rollupSeries(acc, r, rollup),
    rollupMap(acc, r, rollup, "countryMap", "clientCountryName", 50),
    rollupMap(acc, r, rollup, "responseStatusMap", "edgeResponseStatus", 50),
    rollupMap(acc, r, rollup, "contentTypeMap", "edgeResponseContentTypeName", 30),
    rollupMap(acc, r, rollup, "clientHTTPVersionMap", "clientHTTPProtocol", 20),
  ]);

  const totals = points.reduce(
    (a, s) => {
      a.requests += s.requests;
      a.bytes += s.bytes;
      a.cached += s.cached;
      return a;
    },
    { requests: 0, bytes: 0, cached: 0 },
  );
  const cachedPct = totals.requests ? (totals.cached / totals.requests) * 100 : null;
  const byCacheStatus: HttpGroup[] = totals.requests
    ? [
        { key: "cached", requests: totals.cached, bytes: 0 },
        { key: "uncached", requests: Math.max(0, totals.requests - totals.cached), bytes: 0 },
      ]
    : [];

  return {
    timeDim: rollup.timeDim,
    series: points.map(({ t, requests, bytes }) => ({ t, requests, bytes })),
    byCountry,
    byStatus,
    byHost: [] as HttpGroup[],
    byPath: [] as HttpGroup[],
    byContentType,
    byHttpVersion,
    byCacheStatus,
    perf: null,
    totals: { requests: totals.requests, bytes: totals.bytes, visits: null, uniqueIps, cachedPct },
  };
}

async function getHttpStats(acc: Account, url: URL): Promise<Response> {
  const r = parseHttpRange(url);
  const { value: payload, cacheState } = await cachedAnalytics(
    acc,
    "http-stats",
    { zone: r.zoneTag, from: r.sinceIso, to: r.untilIso },
    () => buildHttpStats(acc, r),
  );
  return json({ ...payload, cache: cacheState }, { headers: { "x-cache": cacheState } });
}

// Per-zone/plan limits for the HTTP dataset, queried from the GraphQL Settings node. Unlike WAF
// events (24 h on Free), httpRequestsAdaptiveGroups is retained much longer — and exactly how long
// depends on the zone's plan, so we ask Cloudflare instead of hard-coding a guess. The dashboard
// uses this to populate the time-range dropdown with everything the zone is actually allowed to read.
async function getHttpSettings(acc: Account, url: URL): Promise<Response> {
  const zone = requireZone(url);
  const limits = await httpLimitsSeconds(acc, zone);
  return json(limits, {
    headers: { "cache-control": limits.maxRangeSeconds > 0 ? "private, max-age=300" : "no-store" },
  });
}

async function getWafSettings(acc: Account, url: URL): Promise<Response> {
  const zone = requireZone(url);
  const limit = await wafLimitSeconds(acc, zone);
  return json(limit, {
    headers: { "cache-control": limit.source === "cloudflare" ? "private, max-age=300" : "no-store" },
  });
}

// ── Cloudflare Access verification ──────────────────────────────────────────────
// Production API requests require a valid Access JWT. The only bypass is an explicit development
// flag on a loopback URL; setting that flag on a deployed Worker cannot disable authentication.

type AccessJwk = { kid?: string; n?: string; e?: string };
type JwksCacheEntry = { keys: AccessJwk[]; exp: number; lastForcedRefreshAt: number };

function isUsableAccessJwk(key: unknown): key is AccessJwk & { kid: string; n: string; e: string } {
  if (!key || typeof key !== "object" || Array.isArray(key)) return false;
  const { kid, n, e } = key as Record<string, unknown>;
  return typeof kid === "string" && kid !== "" && typeof n === "string" && n !== "" &&
    typeof e === "string" && e !== "";
}
const jwksCache = new Map<string, JwksCacheEntry>();
const JWKS_TTL_MS = 3_600_000;
const JWKS_UNKNOWN_KID_REFRESH_MS = 60_000;

function b64urlToBytes(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToJson<T>(s: string): T {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(s))) as T;
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "localhost" || normalized === "::1") return true;
  const octets = normalized.split(".");
  return (
    octets.length === 4 &&
    octets[0] === "127" &&
    octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)
  );
}

async function getAccessJwks(teamDomain: string, refresh = false): Promise<AccessJwk[]> {
  const now = Date.now();
  const cached = jwksCache.get(teamDomain);
  if (cached && cached.exp > now) {
    if (!refresh || now - cached.lastForcedRefreshAt < JWKS_UNKNOWN_KID_REFRESH_MS) return cached.keys;
  }
  const keys = await timedFetch(`${teamDomain}/cdn-cgi/access/certs`, { method: "GET" }, async (res) => {
    if (!res.ok) throw new HttpError(403, "unable to fetch Access signing keys");
    let body: { keys?: unknown };
    try {
      body = (await res.json()) as { keys?: unknown };
    } catch (e) {
      if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) throw e;
      throw new HttpError(403, "unable to fetch Access signing keys");
    }
    // Keep only well-formed RSA public keys, so a malformed entry (e.g. `null`) can neither crash the
    // key lookup with a 500 nor be cached. A key set with nothing usable is a failed fetch: it is
    // rejected with 403 and not cached, so the next request retries.
    const usable = (Array.isArray(body?.keys) ? body.keys : []).filter(isUsableAccessJwk);
    if (!usable.length) throw new HttpError(403, "unable to fetch Access signing keys");
    return usable;
  });
  jwksCache.set(teamDomain, {
    keys,
    exp: now + JWKS_TTL_MS,
    lastForcedRefreshAt: refresh ? now : cached?.lastForcedRefreshAt ?? 0,
  });
  return keys;
}

async function verifyAccess(env: Env, request: Request): Promise<void> {
  const rawTeam = typeof env.CF_ACCESS_TEAM_DOMAIN === "string" ? env.CF_ACCESS_TEAM_DOMAIN.trim() : "";
  const aud = typeof env.CF_ACCESS_AUD === "string" ? env.CF_ACCESS_AUD.trim() : "";
  const allowLocal =
    env.ALLOW_UNAUTHENTICATED_LOCAL_DEV === "true" && isLoopbackHostname(new URL(request.url).hostname);
  if (!rawTeam || !aud) {
    if (!rawTeam && !aud && allowLocal) return;
    throw new HttpError(503, "Cloudflare Access verification is not configured");
  }

  let teamUrl: URL;
  try {
    teamUrl = new URL(rawTeam.includes("://") ? rawTeam : `https://${rawTeam}`);
  } catch {
    throw new HttpError(503, "invalid Cloudflare Access team domain");
  }
  if (
    teamUrl.protocol !== "https:" ||
    teamUrl.username ||
    teamUrl.password ||
    (teamUrl.pathname !== "/" && teamUrl.pathname !== "") ||
    teamUrl.search ||
    teamUrl.hash
  ) {
    throw new HttpError(503, "invalid Cloudflare Access team domain");
  }
  const teamDomain = teamUrl.origin;

  const fromCookie = (request.headers.get("cookie") ?? "")
    .split(/;\s*/)
    .find((c) => c.startsWith("CF_Authorization="))
    ?.slice("CF_Authorization=".length);
  const token = request.headers.get("cf-access-jwt-assertion") || fromCookie;
  if (!token) throw new HttpError(403, "missing Cloudflare Access token");

  const segments = token.split(".");
  if (segments.length !== 3) throw new HttpError(403, "malformed Access token");
  const [rawHeader, rawPayload, rawSig] = segments;

  let header: { alg?: string; kid?: string };
  let payload: { aud?: string | string[]; exp?: number; nbf?: number; iss?: string };
  try {
    header = b64urlToJson(rawHeader);
    payload = b64urlToJson(rawPayload);
  } catch {
    throw new HttpError(403, "invalid Access token");
  }
  if (!header || typeof header !== "object" || Array.isArray(header) ||
      !payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new HttpError(403, "invalid Access token");
  }
  if (header.alg !== "RS256" || !header.kid) throw new HttpError(403, "unsupported Access token");

  let jwk = (await getAccessJwks(teamDomain)).find((k) => k.kid === header.kid);
  if (!jwk) {
    jwk = (await getAccessJwks(teamDomain, true)).find((k) => k.kid === header.kid);
  }
  if (!jwk?.n || !jwk.e) throw new HttpError(403, "unknown Access signing key");

  // A malformed signature segment (invalid base64) or an unusable key must reject the token with 403,
  // not escape as an unhandled 500.
  let ok = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      b64urlToBytes(rawSig),
      new TextEncoder().encode(`${rawHeader}.${rawPayload}`),
    );
  } catch {
    ok = false;
  }
  if (!ok) throw new HttpError(403, "invalid Access token signature");

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= nowSeconds) {
    throw new HttpError(403, "expired Access token");
  }
  if (payload.nbf !== undefined &&
      (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || payload.nbf > nowSeconds)) {
    throw new HttpError(403, "Access token is not valid yet");
  }
  if (payload.iss !== teamDomain) throw new HttpError(403, "Access token issuer mismatch");
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(aud)) throw new HttpError(403, "Access token audience mismatch");
}

// ── Entrypoint ────────────────────────────────────────────────────────────────

// Zone-scoped endpoints; each runs only after the zone was verified to belong to the account.
const ZONE_ROUTES = new Map<string, (account: Account, url: URL) => Promise<Response>>([
  ["/api/log", (account, url) => getEvents(account, parseFilters(url))],
  ["/api/stats", (account, url) => getSummary(account, parseFilters(url))],
  ["/api/http-stats", getHttpStats],
  ["/api/http-settings", getHttpSettings],
  ["/api/waf-settings", getWafSettings],
  ["/api/export.csv", (account, url) => exportCsv(account, parseFilters(url))],
]);

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      const res = await env.ASSETS.fetch(request);
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(staticSecurityHeaders())) headers.set(k, v);
      // Always revalidate assets so a redeploy takes effect immediately instead of serving a stale
      // app.js/index.html from the browser or edge cache (the dashboard is small — 304s are cheap).
      headers.set("cache-control", "no-cache");
      return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
    }

    try {
      // The API is read-only; refusing other methods keeps it from ever acting on a cross-site form post.
      if (request.method !== "GET" && request.method !== "HEAD") {
        return json({ error: "method not allowed" }, { status: 405, headers: { allow: "GET, HEAD" } });
      }

      await verifyAccess(env, request);

      if (url.pathname === "/api/accounts") return listAccounts(env);

      const zoneRoute = ZONE_ROUTES.get(url.pathname);
      if (url.pathname !== "/api/zones" && !zoneRoute) return err(404, "not found");

      const account = pickAccount(env, url);
      if (!zoneRoute) return await listZones(account);

      await assertAccountZone(account, requireZone(url));
      return await zoneRoute(account, url);
    } catch (e) {
      if (e instanceof HttpError) return err(e.status, e.message);
      console.error("Unhandled API error:", e);
      return err(500, "internal server error");
    }
  },
} satisfies ExportedHandler<Env>;
