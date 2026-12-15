/**
 * Lab 4 tests — Server-Side Request Forgery (SSRF).
 *
 * The headline assertions: the same internal URL must be fetched by the
 * vulnerable handler and blocked — before any fetch happens — by the
 * secure one. A counting fetcher proves the "before" part, which is the
 * property that actually matters.
 */

import test from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWED_HOST,
  fetchUrlSecure,
  fetchUrlVulnerable,
  fixtureFetcher,
  INTERNAL_METADATA_URL,
  PUBLIC_GUIDE_URL,
  type Fetcher,
} from "../src/labs/ssrf.ts";

/** Wrap the fixture upstream and record every URL it is asked for. */
function countingFetcher(): { fetcher: Fetcher; calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    fetcher: (url) => {
      calls.push(url.href);
      return fixtureFetcher(url);
    },
  };
}

test("VULNERABLE: the cloud metadata endpoint is fetched and leaked", () => {
  const result = fetchUrlVulnerable(INTERNAL_METADATA_URL);

  assert.equal(result.outcome, "fetched");
  assert.equal(result.status, 200);
  assert.ok(
    result.outcome === "fetched" && result.body.includes("LAB-ONLY-FAKE-TOKEN"),
  );
});

test("VULNERABLE: a loopback admin panel is reachable through the server", () => {
  for (const url of ["http://localhost:8080/admin", "http://127.0.0.1:8080/admin"]) {
    const result = fetchUrlVulnerable(url);
    assert.equal(result.outcome, "fetched", url);
    assert.equal(result.status, 200, url);
  }
});

test("VULNERABLE: a redirect from an allowed host to metadata is followed", () => {
  const result = fetchUrlVulnerable(`https://${ALLOWED_HOST}/partner`);

  assert.equal(result.outcome, "fetched");
  assert.equal(
    result.outcome === "fetched" ? result.finalUrl : null,
    INTERNAL_METADATA_URL,
  );
  assert.ok(
    result.outcome === "fetched" && result.body.includes("LAB-ONLY-FAKE-TOKEN"),
  );
});

test("VULNERABLE: a lookalike host is fetched without question", () => {
  const result = fetchUrlVulnerable(`https://${ALLOWED_HOST}.evil.example/guide`);
  assert.equal(result.outcome, "fetched");
  assert.equal(result.status, 200);
});

test("SECURE: the allowlisted public guide still works", () => {
  const result = fetchUrlSecure(PUBLIC_GUIDE_URL);

  assert.equal(result.outcome, "fetched");
  assert.equal(result.status, 200);
  assert.ok(result.outcome === "fetched" && result.body.includes("Public guide"));
});

test("SECURE: the metadata endpoint is blocked before any fetch", () => {
  const { fetcher, calls } = countingFetcher();
  const result = fetchUrlSecure(INTERNAL_METADATA_URL, fetcher);

  assert.equal(result.outcome, "blocked");
  assert.equal(result.status, 403);
  // The load-bearing assertion: no request was made at all. Filtering the
  // response afterwards would still have sent the internal request.
  assert.deepEqual(calls, []);
});

test("SECURE: loopback hosts are blocked before any fetch", () => {
  for (const url of ["http://localhost:8080/admin", "https://127.0.0.1/admin"]) {
    const { fetcher, calls } = countingFetcher();
    const result = fetchUrlSecure(url, fetcher);
    assert.equal(result.outcome, "blocked", url);
    assert.deepEqual(calls, [], url);
  }
});

test("SECURE: a redirect to an internal address is blocked at the second hop", () => {
  const { fetcher, calls } = countingFetcher();
  const result = fetchUrlSecure(`https://${ALLOWED_HOST}/partner`, fetcher);

  assert.equal(result.outcome, "blocked");
  assert.equal(result.status, 403);
  // Only the allowlisted first hop was fetched; the metadata URL never was.
  assert.deepEqual(calls, [`https://${ALLOWED_HOST}/partner`]);
});

test("SECURE: a redirect that stays on the allowlist is followed", () => {
  const result = fetchUrlSecure(`https://${ALLOWED_HOST}/old-guide`);

  assert.equal(result.outcome, "fetched");
  assert.equal(result.status, 200);
  assert.equal(
    result.outcome === "fetched" ? result.redirectsFollowed : null,
    1,
  );
  assert.equal(
    result.outcome === "fetched" ? result.finalUrl : null,
    PUBLIC_GUIDE_URL,
  );
});

test("SECURE: downgrading the allowed host to http is blocked", () => {
  const { fetcher, calls } = countingFetcher();
  const result = fetchUrlSecure(`http://${ALLOWED_HOST}/guide`, fetcher);

  assert.equal(result.outcome, "blocked");
  assert.deepEqual(calls, []);
});

test("SECURE: the userinfo trick does not smuggle an internal host through", () => {
  // Here "docs.example.com" is the username; the real host is the
  // metadata address. A substring check would wave this through.
  const { fetcher, calls } = countingFetcher();
  const result = fetchUrlSecure(
    `https://${ALLOWED_HOST}@169.254.169.254/latest/meta-data/`,
    fetcher,
  );

  assert.equal(result.outcome, "blocked");
  assert.deepEqual(calls, []);
});

test("SECURE: embedded credentials are blocked even on the allowed host", () => {
  const result = fetchUrlSecure(`https://user:pass@${ALLOWED_HOST}/guide`);
  assert.equal(result.outcome, "blocked");
});

test("SECURE: lookalike and trailing-dot hosts are blocked", () => {
  for (const url of [
    `https://${ALLOWED_HOST}.evil.example/guide`,
    `https://${ALLOWED_HOST}./guide`,
    `https://evil-${ALLOWED_HOST}/guide`,
  ]) {
    const { fetcher, calls } = countingFetcher();
    const result = fetchUrlSecure(url, fetcher);
    assert.equal(result.outcome, "blocked", url);
    assert.deepEqual(calls, [], url);
  }
});

test("SECURE: a non-standard port on the allowed host is blocked", () => {
  const result = fetchUrlSecure(`https://${ALLOWED_HOST}:8443/guide`);
  assert.equal(result.outcome, "blocked");
});

test("SECURE: an unknown path on the allowed host is a plain 404, not a block", () => {
  // The allowlist governs where requests may go, not which pages exist.
  const result = fetchUrlSecure(`https://${ALLOWED_HOST}/no-such-page`);

  assert.equal(result.outcome, "fetched");
  assert.equal(result.status, 404);
});

test("both handlers reject a malformed URL, and secure never fetches it", () => {
  assert.equal(fetchUrlVulnerable("not a url").status, 400);

  const { fetcher, calls } = countingFetcher();
  const result = fetchUrlSecure("not a url", fetcher);
  assert.equal(result.outcome, "error");
  assert.equal(result.status, 400);
  assert.deepEqual(calls, []);
});
