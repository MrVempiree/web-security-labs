/**
 * Lab 4 — Server-Side Request Forgery (SSRF)
 * OWASP Top 10: A10:2021 — Server-Side Request Forgery
 * CWE-918 — Server-Side Request Forgery (SSRF)
 *
 * WHAT THIS LAB SHOWS
 * -------------------
 * SSRF happens when a server fetches a URL that a user controls, without
 * checking where that URL actually points. The request then comes from the
 * server's network position, so it can reach things the user cannot reach
 * directly: cloud metadata endpoints, loopback admin panels, and other
 * internal services. The classic payoff is the cloud metadata service at
 * 169.254.169.254, which hands out credentials to anything that can ask.
 *
 * This module pairs a deliberately broken fetcher with a correct one. The
 * broken one fetches whatever it is given and follows redirects blindly.
 * The correct one validates the URL against an allowlist *before* fetching,
 * and re-validates every redirect hop, because an allowlisted URL that
 * redirects to an internal address is still SSRF.
 *
 * SCOPE AND LIMITATIONS (read before drawing conclusions)
 * -------------------------------------------------------
 *  - No real network is involved. The "upstream" is an in-memory fixture
 *    table (`fixtureFetcher`), so the lab can model a metadata endpoint
 *    without ever contacting one. Nothing here makes an external call.
 *  - DNS is not modelled. A production allowlist must also resolve the
 *    hostname and reject private/reserved addresses, and must defend
 *    against DNS rebinding (the name resolving differently between the
 *    check and the fetch). An exact-host allowlist like the one here is
 *    only sufficient when the allowed host itself is trusted.
 *  - The allowlist is deliberately exact: one host, https only, no
 *    credentials, no non-standard port. Suffix matching
 *    (`endsWith(".example.com")`) and substring checks are how real SSRF
 *    fixes get bypassed, so the tests pin those cases down.
 */

export const ALLOWED_HOST = "docs.example.com";
export const PUBLIC_GUIDE_URL = `https://${ALLOWED_HOST}/guide`;
export const INTERNAL_METADATA_URL =
  "http://169.254.169.254/latest/meta-data/iam/security-credentials/lab-role";

export type UpstreamResponse = {
  readonly status: number;
  readonly body: string;
  readonly location?: string;
};

/** Fetches one URL. Injected so tests can prove when it is *not* called. */
export type Fetcher = (url: URL) => UpstreamResponse;

export type FetchResult =
  | {
      readonly outcome: "fetched";
      readonly status: number;
      readonly body: string;
      readonly finalUrl: string;
      readonly redirectsFollowed: number;
    }
  | {
      readonly outcome: "blocked";
      readonly status: 403;
      readonly error: "blocked";
      readonly reason: string;
      readonly url: string;
    }
  | {
      readonly outcome: "error";
      readonly status: 400;
      readonly error: "malformed_url";
      readonly url: string;
    };

/**
 * The synthetic upstream. Keys are exact URLs; anything else is a 404.
 * All bodies are fake — the "credentials" below are lab fixtures, not
 * real secrets, and no request ever leaves the process.
 */
const FIXTURES: Readonly<Record<string, UpstreamResponse>> = {
  [PUBLIC_GUIDE_URL]: {
    status: 200,
    body: "Public guide: getting started with the lab API.",
  },
  [`https://${ALLOWED_HOST}/old-guide`]: {
    status: 302,
    body: "",
    location: PUBLIC_GUIDE_URL,
  },
  // An allowlisted URL that redirects somewhere internal. Validating only
  // the first URL is the most common way an SSRF fix fails in practice.
  [`https://${ALLOWED_HOST}/partner`]: {
    status: 302,
    body: "",
    location: INTERNAL_METADATA_URL,
  },
  [INTERNAL_METADATA_URL]: {
    status: 200,
    body: JSON.stringify({
      Code: "Success",
      AccessKeyId: "LAB-ONLY-FAKE-KEY",
      SecretAccessKey: "LAB-ONLY-FAKE-SECRET",
      Token: "LAB-ONLY-FAKE-TOKEN",
    }),
  },
  "http://localhost:8080/admin": {
    status: 200,
    body: "Internal admin panel (synthetic).",
  },
  "http://127.0.0.1:8080/admin": {
    status: 200,
    body: "Internal admin panel (synthetic).",
  },
  // A lookalike host: it *contains* the allowed host as a prefix label.
  [`https://${ALLOWED_HOST}.evil.example/guide`]: {
    status: 200,
    body: "Attacker-controlled lookalike host (synthetic).",
  },
};

/** Default upstream: exact-match fixture lookup, never the network. */
export function fixtureFetcher(url: URL): UpstreamResponse {
  return FIXTURES[url.href] ?? { status: 404, body: "not found (fixture)" };
}

const MAX_REDIRECTS = 5;

function parseUrl(input: string): URL | null {
  try {
    return new URL(input);
  } catch {
    return null;
  }
}

/**
 * VULNERABLE — fetch whatever the user supplied, follow redirects blindly.
 *
 * There is no check on scheme, host, or port, so the server's network
 * position is handed to whoever controls the URL. Point it at the metadata
 * endpoint or a loopback admin panel and it happily returns the response.
 * Even starting from a "safe" URL is not safe: a redirect to an internal
 * address is followed without question.
 *
 * Do not copy this. It exists to be read next to `fetchUrlSecure`.
 */
export function fetchUrlVulnerable(
  input: string,
  fetcher: Fetcher = fixtureFetcher,
): FetchResult {
  let url = parseUrl(input);
  if (url === null) {
    return { outcome: "error", status: 400, error: "malformed_url", url: input };
  }

  let redirectsFollowed = 0;
  for (;;) {
    const response = fetcher(url);
    if (
      response.location !== undefined &&
      response.status >= 300 &&
      response.status < 400 &&
      redirectsFollowed < MAX_REDIRECTS
    ) {
      const next = parseUrl(new URL(response.location, url).href);
      if (next === null) {
        return {
          outcome: "fetched",
          status: response.status,
          body: response.body,
          finalUrl: url.href,
          redirectsFollowed,
        };
      }
      url = next;
      redirectsFollowed += 1;
      continue;
    }
    return {
      outcome: "fetched",
      status: response.status,
      body: response.body,
      finalUrl: url.href,
      redirectsFollowed,
    };
  }
}

export type UrlValidation =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

/**
 * The allowlist check. Exact host match, https only, no embedded
 * credentials, no non-standard port. Each rule closes a specific bypass:
 *
 *  - exact host: defeats `docs.example.com.evil.example` and the
 *    trailing-dot form `docs.example.com.`, which suffix/substring checks
 *    let through;
 *  - https only: defeats downgrading the allowed host to plain http;
 *  - no credentials: defeats `https://docs.example.com@169.254.169.254/`,
 *    where the allowed name is really just the username;
 *  - standard port only: the allowed host on another port may be a
 *    different, internal service.
 */
export function validateSecureUrl(url: URL): UrlValidation {
  if (url.protocol !== "https:") {
    return { ok: false, reason: `scheme "${url.protocol}" is not allowed` };
  }
  if (url.username !== "" || url.password !== "") {
    return { ok: false, reason: "URLs with embedded credentials are not allowed" };
  }
  if (url.hostname !== ALLOWED_HOST) {
    return { ok: false, reason: `host "${url.hostname}" is not on the allowlist` };
  }
  if (url.port !== "" && url.port !== "443") {
    return { ok: false, reason: `port "${url.port}" is not allowed` };
  }
  return { ok: true };
}

/**
 * SECURE — validate before fetching, and re-validate every redirect hop.
 *
 * The load-bearing property is ordering: validation happens *before* the
 * fetcher is called, so a blocked URL never produces a request at all.
 * The tests prove this with a counting fetcher. Checking the response
 * afterwards would be too late — the internal request would already have
 * been made, which is the whole vulnerability.
 */
export function fetchUrlSecure(
  input: string,
  fetcher: Fetcher = fixtureFetcher,
): FetchResult {
  let url = parseUrl(input);
  if (url === null) {
    return { outcome: "error", status: 400, error: "malformed_url", url: input };
  }

  let redirectsFollowed = 0;
  for (;;) {
    const validation = validateSecureUrl(url);
    if (!validation.ok) {
      return {
        outcome: "blocked",
        status: 403,
        error: "blocked",
        reason: validation.reason,
        url: url.href,
      };
    }

    const response = fetcher(url);
    if (
      response.location !== undefined &&
      response.status >= 300 &&
      response.status < 400 &&
      redirectsFollowed < MAX_REDIRECTS
    ) {
      const next = parseUrl(new URL(response.location, url).href);
      if (next === null) {
        return {
          outcome: "fetched",
          status: response.status,
          body: response.body,
          finalUrl: url.href,
          redirectsFollowed,
        };
      }
      url = next;
      redirectsFollowed += 1;
      continue;
    }
    return {
      outcome: "fetched",
      status: response.status,
      body: response.body,
      finalUrl: url.href,
      redirectsFollowed,
    };
  }
}
