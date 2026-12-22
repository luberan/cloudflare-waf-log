import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker, { parseHttpRange } from "../src/index";

const HOUR = 60 * 60 * 1000;
const NOW = Date.parse("2026-09-10T12:00:00Z");
const ACCOUNT_ID = "00000000000000000000000000000000";

type Query = { name: string; text: string; variables: any };
type ZoneResult = Record<string, unknown> | Error | Response;

function configuredEnv(extra: Record<string, unknown> = {}) {
  return {
    ASSETS: { fetch: vi.fn(async () => new Response("asset")) },
    ALLOW_UNAUTHENTICATED_LOCAL_DEV: "true",
    CFACC_TEST_LABEL: "Test account",
    CFACC_TEST_ACCOUNT: ACCOUNT_ID,
    CFACC_TEST_TOKEN: "test-token",
    ...extra,
  } as any;
}

const day = { notOlderThan: 86400, maxDuration: 86400 };
const limits = {
  WafSettings: { settings: { firewallEventsAdaptive: day } },
  HttpSettings: {
    settings: {
      httpRequestsAdaptiveGroups: day,
      httpRequests1hGroups: { notOlderThan: 259200, maxDuration: 259200 },
      httpRequests1dGroups: { notOlderThan: 2592000, maxDuration: 2592000 },
    },
  },
  HttpCore: { series: [], country: [], status: [], host: [], path: [] },
  HttpPerf: { series: [], overall: [] },
  HttpGroup: { g: [] },
  RollupMap: { g: [] },
  RollupSeries: { series: [], total: [] },
} satisfies Record<string, ZoneResult>;

/** Stubs Cloudflare's REST + GraphQL APIs; `results` maps a GraphQL operation name to its zone node. */
function stubCloudflare(results: Record<string, ZoneResult | ((query: Query) => ZoneResult)> = {}) {
  const queries: Query[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = new URL(String(input));
    const prefix = "/client/v4/zones/";
    if (url.pathname.startsWith(prefix)) {
      return Response.json({
        success: true,
        result: { id: decodeURIComponent(url.pathname.slice(prefix.length)), account: { id: ACCOUNT_ID } },
      });
    }
    const { query: text, variables } = JSON.parse(String(init?.body));
    const query: Query = { name: text.match(/query (\w+)/)[1], text, variables };
    queries.push(query);
    const configured = ({ ...limits, ...results } as Record<string, any>)[query.name];
    const result = typeof configured === "function" ? configured(query) : configured;
    if (result === undefined) throw new Error(`Unexpected GraphQL query: ${query.name}`);
    if (result instanceof Error) return Response.json({ data: null, errors: [{ message: result.message }] });
    if (result instanceof Response) return result;
    return Response.json({ data: { viewer: { zones: [result] } } });
  }));
  return queries;
}

let zoneCounter = 0;
/** A fresh zone per call keeps the isolate-wide settings caches from leaking between tests. */
function apiUrl(endpoint: string, params: Record<string, string> = {}) {
  const query = new URLSearchParams({ account: "test", zone: `regression-${zoneCounter++}`, ...params });
  return `http://127.0.0.1/api/${endpoint}?${query}`;
}

function range(hours: number, untilMs = NOW) {
  return { since: new Date(untilMs - hours * HOUR).toISOString(), until: new Date(untilMs).toISOString() };
}

async function get(url: string, env = configuredEnv()) {
  const response = await worker.fetch(new Request(url), env);
  return { status: response.status, headers: response.headers, body: await response.json() as any };
}

let nowSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  nowSpy = vi.spyOn(Date, "now").mockReturnValue(NOW);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.stubGlobal("caches", {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("WAF snapshot", () => {
  it("reuses the cached sample for a facet toggle when the range equals the retention limit", async () => {
    const entries = new Map<string, Response>();
    vi.stubGlobal("caches", { default: {
      match: async (key: Request) => entries.get(key.url)?.clone(),
      put: async (key: Request, value: Response) => { entries.set(key.url, value.clone()); },
    } });
    const queries = stubCloudflare({ Events: { firewallEventsAdaptive: [
      { datetime: "2026-09-10T11:00:00Z", action: "block", clientCountryName: "US" },
      { datetime: "2026-09-10T10:00:00Z", action: "block", clientCountryName: "CZ" },
    ] } });
    const url = apiUrl("stats", range(24));

    nowSpy.mockReturnValue(NOW + 500);
    const first = await get(url);
    nowSpy.mockReturnValue(NOW + 20_000);
    const facet = await get(`${url}&country=US`);

    expect(first.body.cache).toBe("MISS");
    expect(facet.body.cache).toBe("HIT");
    expect(facet.body.matchedSampledRows).toBe(1);
    // The range describes the cached sample, not the moment of the facet toggle.
    expect(facet.body.range).toEqual(first.body.range);
    expect(queries.filter(query => query.name === "Events")).toHaveLength(1);
  });

  it.each(["stats", "http-stats"])("does not report %s boundary drift as a clamped range", async (endpoint) => {
    stubCloudflare({ Events: { firewallEventsAdaptive: [] } });
    nowSpy.mockReturnValue(NOW + 700);

    const drifted = await get(apiUrl(endpoint, range(24)));

    expect(drifted.status).toBe(200);
    expect(drifted.body.range.clamped).toBe(false);
    expect(drifted.body.range.effectiveSince).toBe(new Date(NOW + 700 - 24 * HOUR).toISOString());
  });

  it("still reports a materially shortened WAF range as clamped", async () => {
    stubCloudflare({ Events: { firewallEventsAdaptive: [] } });

    const { body } = await get(apiUrl("stats", range(72)));

    expect(body.range).toMatchObject({ clamped: true, requestedSeconds: 259200, effectiveSeconds: 86400 });
  });

  it("counts each facet without its own filter but with all the others", async () => {
    const event = (country: string, host: string, extra = {}) => ({
      datetime: "2026-09-10T11:30:00Z", action: "block", source: "waf", clientAsn: "1",
      clientCountryName: country, clientRequestHTTPHost: host, clientRequestPath: "/", ruleId: "r", userAgent: "ua", ...extra,
    });
    stubCloudflare({ Events: { firewallEventsAdaptive: [
      event("US", "a.test"), event("US", "a.test"), event("CZ", "a.test"), event("US", "b.test"), event("CZ", "b.test"),
    ] } });

    const { body } = await get(apiUrl("stats", { ...range(1), country: "US", host: "a.test" }));

    expect(body.matchedSampledRows).toBe(2);
    expect(body.byCountry).toEqual([{ key: "US", count: 2 }, { key: "CZ", count: 1 }]);
    expect(body.byHost).toEqual([{ key: "a.test", count: 2 }, { key: "b.test", count: 1 }]);
    expect(body.byPath).toEqual([{ key: "/", count: 2 }]);
    expect(body.series).toEqual([{ hour: "2026-09-10T11:00:00Z", action: "block", count: 2 }]);
  });

  it("groups missing and empty values under one (unknown) key", async () => {
    stubCloudflare({ Events: { firewallEventsAdaptive: [
      { datetime: "2026-09-10T11:30:00Z", userAgent: "", ruleId: "" },
      { datetime: "2026-09-10T11:31:00Z", userAgent: null },
      // A client can send the placeholder itself; it must not produce a second row with the same key.
      { datetime: "2026-09-10T11:32:00Z", userAgent: "(unknown)" },
    ] } });

    const { body } = await get(apiUrl("stats", range(1)));

    expect(body.byUserAgent).toEqual([{ key: "(unknown)", count: 3 }]);
    expect(body.byRule).toEqual([{ key: "(unknown)", count: 3 }]);
    expect(body.series).toEqual([{ hour: "2026-09-10T11:00:00Z", action: "(unknown)", count: 3 }]);
  });
});

describe("HTTP roll-up buckets", () => {
  it("uses the daily roll-up when the hour containing the range is no longer retained", async () => {
    // 72 h of hourly retention ends at 12:37, so the 12:00 bucket that holds this window is gone.
    nowSpy.mockReturnValue(Date.parse("2026-09-10T12:37:00Z"));
    const queries = stubCloudflare();

    const { status, body } = await get(apiUrl("http-stats", { since: "2026-09-07T12:40:00Z", until: "2026-09-07T12:50:00Z" }));

    expect(status).toBe(200);
    expect(body.dataset).toBe("daily");
    expect(queries.some(query => query.text.includes("httpRequests1hGroups(") )).toBe(false);
  });

  it("starts an hourly roll-up at the first bucket Cloudflare can return", async () => {
    const until = NOW + 37 * 60_000;
    nowSpy.mockReturnValue(until);
    const queries = stubCloudflare();

    const { body } = await get(apiUrl("http-stats", range(72, until)));

    expect(body.dataset).toBe("hourly");
    expect(body.range.effectiveSince).toBe("2026-09-07T13:00:00.000Z");
    expect(body.range.clamped).toBe(false);
    expect(queries.find(query => query.name === "RollupSeries")!.text).toContain('datetime_geq: "2026-09-07T13:00:00.000Z"');
  });

  it("covers a historical window that is shorter than one hourly bucket", async () => {
    stubCloudflare({ RollupSeries: ({ text }: Query) => {
      const [, since, until] = text.match(/datetime_geq: "([^"]+)", datetime_leq: "([^"]+)"/)!;
      const bucket = "2026-09-08T10:00:00Z";
      const inside = Date.parse(bucket) >= Date.parse(since) && Date.parse(bucket) <= Date.parse(until);
      return { total: [], series: inside ? [{ dimensions: { datetime: bucket }, sum: { requests: 7, bytes: 1, cachedRequests: 0 } }] : [] };
    } });

    const { body } = await get(apiUrl("http-stats", { since: "2026-09-08T10:10:00Z", until: "2026-09-08T10:40:00Z" }));

    expect(body.dataset).toBe("hourly");
    expect(body.totals.requests).toBe(7);
  });

  it("includes the partially covered first hour in the adaptive content-type lookup", async () => {
    const until = NOW + 60_000;
    nowSpy.mockReturnValue(until);
    const queries = stubCloudflare();

    await get(apiUrl("http-stats", range(1, until)));

    // 11:01–12:01 overlaps the buckets starting at 11:00 and 12:00.
    expect(queries.find(query => query.name === "RollupMap")!.text).toContain('datetime_geq: "2026-09-10T11:00:00.000Z"');
  });

  it("reports the original roll-up failure without retrying another schema", async () => {
    const queries = stubCloudflare({ RollupSeries: new Error("quota exceeded") });

    const { status, body } = await get(apiUrl("http-stats", range(72)));

    expect(status).toBe(502);
    expect(body.error).toBe("Cloudflare GraphQL error: quota exceeded");
    expect(queries.filter(query => query.name === "RollupSeries")).toHaveLength(1);
  });
});

describe("Request handling", () => {
  it("anchors the default 'since' to the requested 'until'", () => {
    const parsed = parseHttpRange(new URL("https://dashboard.test/api/http-stats?zone=z&until=2026-09-05T12:00:00Z"));

    expect(parsed.sinceIso).toBe("2026-09-04T12:00:00.000Z");
  });

  it("accepts the account id in the case used by the secret names", async () => {
    stubCloudflare();

    expect((await get(apiUrl("waf-settings", { account: "TEST" }))).status).toBe(200);
  });

  it("names accounts whose secrets are incomplete", async () => {
    const partial = await get("http://127.0.0.1/api/accounts", configuredEnv({ CFACC_ACME_LABEL: "ACME", CFACC_ACME_ACCOUNT: "1" }));
    const none = await get("http://127.0.0.1/api/accounts", configuredEnv({ CFACC_TEST_TOKEN: "" }));

    expect(partial.body).toEqual({ accounts: [{ id: "test", label: "Test account" }], incomplete: ["ACME"] });
    expect(none.body).toEqual({ accounts: [], incomplete: ["TEST"] });
  });

  it.each(["log", "export.csv"])("sends the ASN filter of %s as strings, as Cloudflare's schema requires", async (endpoint) => {
    const queries = stubCloudflare({ Events: { firewallEventsAdaptive: [] } });

    const response = await worker.fetch(new Request(apiUrl(endpoint, { ...range(1), asn: "AS13335,0" })), configuredEnv());

    expect(response.status).toBe(200);
    expect(queries.find(query => query.name === "Events")!.variables.filter.clientAsn_in).toEqual(["13335", "0"]);
  });

  it("maps a failed connection to Cloudflare to 502", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("Network connection lost."); }));

    const { status, body } = await get("http://127.0.0.1/api/zones?account=test");

    expect(status).toBe(502);
    expect(body.error).toBe("upstream request to Cloudflare failed");
  });

  it("explains a GraphQL response without data", async () => {
    stubCloudflare({ Events: Response.json({ data: null }, { statusText: "OK" }) });

    const { status, body } = await get(apiUrl("log", range(1)));

    expect(status).toBe(502);
    expect(body.error).toBe("Cloudflare GraphQL error: response without data");
  });

  it("serves CSV with nosniff and neutralizes formulas behind a line feed", async () => {
    stubCloudflare({ Events: { firewallEventsAdaptive: [{ userAgent: "\n=1+1", clientRequestPath: "=1+1" }] } });

    const response = await worker.fetch(new Request(apiUrl("export.csv", range(1))), configuredEnv());
    const text = await response.text();

    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(text).toContain("'=1+1");
    expect(text).toContain("\"'\n=1+1\"");
  });
});
