/**
 * Shared API mocking for the E2E suite.
 *
 * Every `/api/v1/*` request is fulfilled by `page.route()` — no real backend
 * is contacted. This models a logged-in account and a small set of enrichment
 * responses. The auth endpoints emulate the cookie + CSRF behaviour closely
 * enough to drive the UI flows.
 */
import type { Page, Route } from "@playwright/test";

const ACCESS_TOKEN = "e2e-access-token";

const HEALTH = {
  status: "ok",
  service: "ioc-enricher",
  version: "2.0.0",
  providers_configured: 2,
  ai_enabled: false,
};

const PROVIDERS = {
  providers: [
    {
      name: "VirusTotal",
      enabled: true,
      configured: true,
      status: "ready",
      last_error: null,
    },
    {
      name: "AbuseIPDB",
      enabled: true,
      configured: true,
      status: "ready",
      last_error: null,
    },
  ],
  ai_enabled: false,
};

const ENRICHMENT = {
  ioc: "8.8.8.8",
  ioc_type: "ipv4",
  risk: {
    score: 18,
    level: "LOW",
    reasons: ["No malicious detections"],
    detection_confidence: 0.9,
    active_data_points: ["virustotal.harmless"],
    breakdown: { virustotal: 10, abuseipdb: 8 },
  },
  providers: [
    {
      name: "VirusTotal",
      status: "success",
      data_summary: { malicious: 0, harmless: 70 },
      error: null,
      response_time_ms: 120,
    },
  ],
  mitre: [],
  ai_analysis: null,
  meta: { from_cache: false, execution_time_ms: 12, request_id: "e2e-1" },
  report_id: null,
};

const PROVIDER_IDS = ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"] as const;
const PROVIDER_NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce",
};

/** GET /me/provider-keys — strict own-key mode needs a verified key to analyse. */
function providerKeyList(verified: boolean) {
  return {
    encryption_configured: true,
    keys: PROVIDER_IDS.map((provider) => {
      const own = verified && (provider === "virustotal" || provider === "abuseipdb");
      return {
        provider, name: PROVIDER_NAMES[provider], status: own ? "verified" : "not_configured",
        last4: own ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: true,
      };
    }),
  };
}

export const AI_QUOTA = { limit: 10, used: 3, remaining: 7, resets_at: "2027-01-01T00:00:00Z" };

/** GET /me/provider-usage — our own counts, no limit known. */
function providerUsage(verified: boolean) {
  return PROVIDER_IDS.map((provider) => ({
    provider, name: PROVIDER_NAMES[provider],
    key_configured: verified && (provider === "virustotal" || provider === "abuseipdb"),
    used: null, limit: null, remaining: null, period: provider === "zerobounce" ? "credits" : "day",
    resets_at: null, source: null, measured_at: null, requests_today: 0,
  }));
}

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });
}

/**
 * Install the full API mock on a page. `authed` controls whether the initial
 * silent refresh succeeds (simulating a returning, logged-in user). `role`
 * is the role the auth endpoints report (default `analyst`: administrators do
 * not analyse, their mocked API is in adminMock.ts); an unknown string
 * models an account whose role the UI does not recognise.
 *
 * The account is a registered one (it has an e-mail) holding verified
 * provider keys, so analyses are allowed (strict own-key mode).
 * `providerKeys: "none"` models an account without a verified key and
 * `bootstrap: true` the env bootstrap admin (no stored account, no keys): the
 * system administrator. A stored admin has the `manager` level.
 */
export async function installApiMock(
  page: Page,
  opts: {
    authed?: boolean;
    enrichment?: unknown;
    role?: string;
    providerKeys?: "verified" | "none";
    bootstrap?: boolean;
  } = {},
): Promise<void> {
  let loggedIn = opts.authed ?? false;
  const enrichment = opts.enrichment ?? ENRICHMENT;
  const role = opts.role ?? (opts.bootstrap ? "admin" : "analyst");
  const level = role === "admin" ? { admin_level: opts.bootstrap ? "system" : "manager" } : {};
  const user = opts.bootstrap
    ? { username: "admin", role, ...level }
    : { username: "admin", role, ...level, email: "admin@example.com", email_verified: true };
  const verifiedKeys = (opts.providerKeys ?? "verified") === "verified";

  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const method = route.request().method();

    // --- auth ---
    if (path.endsWith("/auth/login") && method === "POST") {
      const payload = route.request().postDataJSON() as {
        username?: string;
        password?: string;
      };
      if (payload?.username === "admin" && payload?.password === "Adm1nPass") {
        loggedIn = true;
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          headers: {
            "set-cookie":
              "ioc_csrf_token=e2e-csrf; Path=/api/v1/auth; SameSite=Lax",
          },
          body: JSON.stringify({
            access_token: ACCESS_TOKEN,
            token_type: "bearer",
            expires_in: 900,
            user,
          }),
        });
      }
      // Mirrors the real backend's generic 401 (web/api/routers/auth.py).
      return json(route, { detail: "Geçersiz kullanıcı adı veya şifre." }, 401);
    }

    if (path.endsWith("/auth/refresh") && method === "POST") {
      if (loggedIn) {
        return json(route, {
          access_token: ACCESS_TOKEN,
          token_type: "bearer",
          expires_in: 900,
          user,
        });
      }
      return json(route, { detail: "No refresh token." }, 401);
    }

    if (path.endsWith("/auth/logout") && method === "POST") {
      loggedIn = false;
      return json(route, { logged_out: true });
    }

    if (path.endsWith("/auth/me") && method === "GET") {
      if (loggedIn) {
        return json(route, user);
      }
      return json(route, { detail: "Unauthorized." }, 401);
    }

    // --- data endpoints ---
    if (path.endsWith("/announcements") && method === "GET") return json(route, { announcements: [], unread_count: 0 });
    if (path.endsWith("/me/ai-quota")) return json(route, { available: true, quota: AI_QUOTA });
    if (path.endsWith("/me/provider-usage")) return json(route, { providers: providerUsage(verifiedKeys) });
    if (/\/me\/provider-usage\/[a-z]+\/refresh$/.test(path)) {
      const id = path.split("/").at(-2);
      return json(route, { ...providerUsage(verifiedKeys).find((u) => u.provider === id), refreshed: false, next_refresh_at: null });
    }
    if (path.endsWith("/me/provider-keys") && method === "GET") {
      if (opts.bootstrap) {
        return json(route, {
          type: "https://errors.ioc-enricher.local/stored-account-required",
          title: "Forbidden", status: 403, detail: "Kayıtlı bir hesap gerekli.",
        }, 403);
      }
      return json(route, providerKeyList(verifiedKeys));
    }
    if (path.endsWith("/health")) return json(route, HEALTH);
    if (path.endsWith("/providers")) return json(route, PROVIDERS);
    if (path.endsWith("/enrich") && method === "POST") {
      return json(route, enrichment);
    }
    if (path.endsWith("/cache") && method === "GET") {
      return json(route, { entries: 3, size_bytes: 4096, ttl_hours: 24 });
    }

    // Fallback — anything unmocked fails loudly.
    return json(route, { detail: "Not mocked." }, 404);
  });
}
