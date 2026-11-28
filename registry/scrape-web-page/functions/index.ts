import { BlockList, isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { attachDatabasePool } from "@neon/functions";
import { Readability } from "@mozilla/readability";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { parseHTML } from "linkedom";
import { Pool } from "pg";
import TurndownService from "turndown";
import { Agent, fetch as pinnedFetch, type Response as FetchResponse } from "undici";

const MAX_BODY_BYTES = 128 * 1024;
const MAX_URL_CHARS = 2_048;
const MAX_PAGE_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const MIN_ARTICLE_CHARS = 200;
const FETCH_TIMEOUT_MS = 10_000;
const USER_AGENT = "Mozilla/5.0 (compatible; NeonFunctionScrape/1.0)";
// Only the standard web ports. Other ports often belong to internal services.
const ALLOWED_PORTS = new Set(["", "80", "443"]);
// Per-user limits. Anyone who can sign up can call /scrape.
const DAILY_SCRAPES_PER_USER = 100;
const MAX_SAVED_PAGES_PER_USER = 500;

// Addresses a public fetch must never reach: loopback, private networks, link-local
// (including cloud metadata at 169.254.169.254), and other reserved ranges.
const BLOCKED = new BlockList();
for (const [address, prefix] of [
	["0.0.0.0", 8],
	["10.0.0.0", 8],
	["100.64.0.0", 10],
	["127.0.0.0", 8],
	["169.254.0.0", 16],
	["172.16.0.0", 12],
	["192.0.0.0", 24],
	["192.168.0.0", 16],
	["198.18.0.0", 15],
	["224.0.0.0", 4],
	["240.0.0.0", 4],
] as const) {
	BLOCKED.addSubnet(address, prefix, "ipv4");
}
for (const [address, prefix] of [
	["::", 96], // unspecified, loopback, and IPv4-compatible (::a.b.c.d)
	["64:ff9b::", 96], // NAT64, which can reach IPv4 addresses
	["64:ff9b:1::", 48], // local-use NAT64
	["100::", 64], // discard
	["2001::", 32], // Teredo
	["2001:db8::", 32], // documentation
	["2002::", 16], // 6to4, which can carry any IPv4 address
	["fc00::", 7], // unique local
	["fe80::", 10], // link-local
	["ff00::", 8], // multicast
] as const) {
	BLOCKED.addSubnet(address, prefix, "ipv6");
}

function isBlockedAddress(address: string, family: number): boolean {
	// IPv4-mapped IPv6 addresses (::ffff:10.0.0.1) are checked as the IPv4 address they carry.
	const mapped = address.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
	if (mapped) return BLOCKED.check(mapped[1]!, "ipv4");
	if (/^::ffff:/i.test(address)) return true;
	return BLOCKED.check(address, family === 6 ? "ipv6" : "ipv4");
}

class BlockedAddressError extends Error {}

// Checks the address again when the connection opens, so a DNS answer that changes after
// assertPublicUrl (DNS rebinding) still can't reach a private address.
const publicOnly = new Agent({
	connect: {
		lookup(hostname, options, callback) {
			lookup(hostname, { all: true, verbatim: true })
				.then((entries) => {
					if (entries.length === 0 || entries.some((e) => isBlockedAddress(e.address, e.family))) {
						callback(new BlockedAddressError("url must point at a public address"), "", 4);
						return;
					}
					if ((options as { all?: boolean }).all) {
						(callback as unknown as (err: null, list: typeof entries) => void)(null, entries);
					} else {
						callback(null, entries[0]!.address, entries[0]!.family);
					}
				})
				.catch((error: NodeJS.ErrnoException) => callback(error, "", 4));
		},
	},
});

const pool = new Pool({
	// pg warns about sslmode=require on every connection; verify-full is what it does anyway.
	connectionString: process.env.DATABASE_URL?.replace("sslmode=require", "sslmode=verify-full"),
	max: 5,
});
attachDatabasePool(pool);

let schema: Promise<void> | undefined;
let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

function ensureSchema(): Promise<void> {
	schema ??= (async () => {
		await pool.query(
			`CREATE TABLE IF NOT EXISTS scraped_pages (
				id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
				user_id text NOT NULL,
				url text NOT NULL,
				final_url text NOT NULL,
				title text NOT NULL,
				image text,
				markdown text NOT NULL,
				saved_at timestamptz NOT NULL DEFAULT now()
			)`,
		);
		await pool.query(
			"CREATE INDEX IF NOT EXISTS scraped_pages_user_idx ON scraped_pages (user_id, saved_at DESC)",
		);
		await pool.query(
			`CREATE TABLE IF NOT EXISTS scrape_usage (
				user_id text NOT NULL,
				day date NOT NULL DEFAULT current_date,
				requests integer NOT NULL,
				PRIMARY KEY (user_id, day)
			)`,
		);
	})().catch((error) => {
		schema = undefined;
		throw error;
	});
	return schema;
}

// Counts one scrape against the caller's daily limit. Returns false once it's used up.
async function useDailyLimit(userId: string): Promise<boolean> {
	await ensureSchema();
	const { rows } = await pool.query<{ requests: number }>(
		`INSERT INTO scrape_usage (user_id, day, requests) VALUES ($1, current_date, 1)
		 ON CONFLICT (user_id, day) DO UPDATE SET requests = scrape_usage.requests + 1
		 RETURNING requests`,
		[userId],
	);
	return rows[0]!.requests <= DAILY_SCRAPES_PER_USER;
}

function jsonError(
	message: string,
	status: number,
	headers?: HeadersInit,
): Response {
	return Response.json({ error: message }, { status, headers });
}

function unauthorized(): Response {
	return jsonError("Unauthorized", 401, { "www-authenticate": "Bearer" });
}

// Verifies the Managed Better Auth JWT. Returns null when the caller is not signed in.
async function verifyCaller(request: Request): Promise<JWTPayload | null> {
	const authorization = request.headers.get("authorization") ?? "";
	if (!authorization.toLowerCase().startsWith("bearer ")) return null;

	const authUrl = process.env.NEON_AUTH_BASE_URL;
	const jwksUrl = process.env.NEON_AUTH_JWKS_URL;
	if (!authUrl || !jwksUrl) return null;

	const issuer = new URL(authUrl).origin;
	jwks ??= createRemoteJWKSet(new URL(jwksUrl));
	try {
		const { payload } = await jwtVerify(
			authorization.slice("bearer ".length),
			jwks,
			{
				issuer,
				audience: issuer,
				algorithms: ["EdDSA"],
			},
		);
		return payload.sub ? payload : null;
	} catch {
		return null;
	}
}

async function readJson(
	request: Request,
): Promise<Record<string, unknown> | null> {
	const length = Number(request.headers.get("content-length") ?? "0");
	if (Number.isFinite(length) && length > MAX_BODY_BYTES) return null;

	const text = await request.text();
	if (text.length > MAX_BODY_BYTES) return null;

	try {
		const body: unknown = JSON.parse(text);
		return typeof body === "object" && body !== null && !Array.isArray(body)
			? (body as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

// Rejects anything that is not an http(s) URL pointing at a public address.
async function assertPublicUrl(url: URL): Promise<string | null> {
	if (url.protocol !== "http:" && url.protocol !== "https:") {
		return "url must use http or https";
	}
	if (url.username || url.password) return "url must not contain credentials";
	if (!ALLOWED_PORTS.has(url.port)) return "url must use port 80 or 443";

	const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
	if (host === "localhost" || host.endsWith(".localhost")) {
		return "url must point at a public address";
	}

	const family = isIP(host);
	let addresses: { address: string; family: number }[];
	if (family !== 0) {
		addresses = [{ address: host, family }];
	} else {
		try {
			addresses = await lookup(host, { all: true, verbatim: true });
		} catch {
			return "url host could not be resolved";
		}
	}

	if (addresses.length === 0 || addresses.some(({ address, family }) => isBlockedAddress(address, family))) {
		return "url must point at a public address";
	}
	return null;
}

class ScrapeError extends Error {
	constructor(
		message: string,
		readonly status: number,
	) {
		super(message);
	}
}

// Follows redirects by hand so every hop is checked against the public-address rule.
async function fetchPage(
	start: URL,
): Promise<{ response: FetchResponse; finalUrl: URL }> {
	let current = start;
	const signal = AbortSignal.timeout(FETCH_TIMEOUT_MS);

	for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
		const problem = await assertPublicUrl(current);
		if (problem) throw new ScrapeError(problem, 400);

		let response: FetchResponse;
		try {
			response = await pinnedFetch(current, {
				dispatcher: publicOnly,
				redirect: "manual",
				signal,
			headers: {
				"user-agent": USER_AGENT,
					accept: "text/html,application/xhtml+xml",
				},
			});
		} catch (error) {
			if ((error as { cause?: unknown }).cause instanceof BlockedAddressError) {
				throw new ScrapeError("url must point at a public address", 400);
			}
			throw error;
		}

		if (response.status >= 300 && response.status < 400) {
			const location = response.headers.get("location");
			await response.body?.cancel();
			if (!location)
				throw new ScrapeError("The page redirected without a location", 502);
			current = new URL(location, current);
			continue;
		}

		return { response, finalUrl: current };
	}
	throw new ScrapeError("The page redirected too many times", 502);
}

async function readHtml(response: FetchResponse): Promise<string> {
	if (!response.body) return "";

	const reader = response.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > MAX_PAGE_BYTES) {
			await reader.cancel();
			throw new ScrapeError("The page is larger than 2 MB", 502);
		}
		chunks.push(value);
	}
	return new TextDecoder().decode(Buffer.concat(chunks));
}

// Makes links and images absolute so the Markdown still works away from the source page.
function absolutize(html: string, base: URL): string {
	const { document } = parseHTML(
		`<!doctype html><html><body>${html}</body></html>`,
	);
	// Keep only web and mail links, so javascript: and data: URLs never reach the Markdown.
	const safe = (value: string, protocols: string[]): string | null => {
		try {
			const absolute = new URL(value, base);
			return protocols.includes(absolute.protocol) ? absolute.href : null;
		} catch {
			return null;
		}
	};
	document.querySelectorAll("a[href]").forEach((element) => {
		const href = safe(element.getAttribute("href")!, ["http:", "https:", "mailto:"]);
		if (href) element.setAttribute("href", href);
		else element.removeAttribute("href");
	});
	document.querySelectorAll("img[src]").forEach((element) => {
		const src = safe(element.getAttribute("src")!, ["http:", "https:"]);
		if (src) element.setAttribute("src", src);
		else element.remove();
	});
	return document.body.innerHTML;
}

const turndown = new TurndownService({
	headingStyle: "atx",
	codeBlockStyle: "fenced",
	bulletListMarker: "-",
});

type Extracted = {
	finalUrl: string;
	title: string;
	byline: string | null;
	excerpt: string | null;
	image: string | null;
	markdown: string;
};

async function extractArticle(url: URL): Promise<Extracted> {
	const { response, finalUrl } = await fetchPage(url);
	if (!response.ok) {
		await response.body?.cancel();
		throw new ScrapeError(`The page responded with ${response.status}`, 502);
	}

	const contentType = response.headers.get("content-type") ?? "";
	if (!/text\/html|application\/xhtml\+xml/i.test(contentType)) {
		await response.body?.cancel();
		throw new ScrapeError("The URL is not an HTML page", 422);
	}

	const html = await readHtml(response);
	const { document } = parseHTML(html);

	// Read the preview image before Readability removes parts of the document.
	const ogImage = document
		.querySelector('meta[property="og:image"], meta[name="og:image"]')
		?.getAttribute("content");
	const image = ogImage ? new URL(ogImage, finalUrl).href : null;

	const article = new Readability(document as unknown as Document).parse();
	// Readability falls back to the whole page when it finds no article, which pulls in
	// navigation and ads. Treat a very short result as no article.
	if (!article?.content || (article.length ?? 0) < MIN_ARTICLE_CHARS) {
		throw new ScrapeError("No readable article found on the page", 422);
	}

	return {
		finalUrl: finalUrl.href,
		title: article.title?.trim() || document.title || finalUrl.hostname,
		byline: article.byline ?? null,
		excerpt: article.excerpt ?? null,
		image,
		markdown: turndown.turndown(absolutize(article.content, finalUrl)).trim(),
	};
}

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const route = url.pathname.replace(/\/{2,}/g, "/").replace(/\/+$/, "") || "/";

		if (route === "/" && request.method === "GET") {
			return Response.json({
				name: "Get the main content of a web page as Markdown",
				routes: [
					"POST /scrape { url, save? }",
					"GET /pages (lists your saved pages)",
				],
			});
		}

		if (route !== "/scrape" && route !== "/pages") {
			return jsonError("Not found", 404);
		}

		const expected = route === "/scrape" ? "POST" : "GET";
		if (request.method !== expected) {
			return new Response(null, { status: 405, headers: { Allow: expected } });
		}

		// Fetching arbitrary URLs and writing rows both need a signed-in caller.
		const caller = await verifyCaller(request);
		if (!caller?.sub) return unauthorized();

		try {
			if (route === "/pages") {
				await ensureSchema();
				const { rows } = await pool.query(
					`SELECT id, url, final_url, title, image, saved_at
					 FROM scraped_pages WHERE user_id = $1
					 ORDER BY saved_at DESC LIMIT 20`,
					[caller.sub],
				);
				return Response.json({ pages: rows });
			}

			const body = await readJson(request);
			if (!body) return jsonError("Send a JSON object body with url", 400);

			if (typeof body.url !== "string" || body.url.trim().length === 0) {
				return jsonError("url must be a non-empty string", 400);
			}
			if (body.url.length > MAX_URL_CHARS) {
				return jsonError(
					`url must be at most ${MAX_URL_CHARS} characters`,
					400,
				);
			}
			if (body.save !== undefined && typeof body.save !== "boolean") {
				return jsonError("save must be true or false", 400);
			}

			let target: URL;
			try {
				target = new URL(body.url.trim());
			} catch {
				return jsonError("url is not a valid URL", 400);
			}

			if (!(await useDailyLimit(caller.sub))) {
				return jsonError(`Daily limit of ${DAILY_SCRAPES_PER_USER} scrapes reached. Try again tomorrow.`, 429);
			}

			const page = await extractArticle(target);

			let savedId: string | undefined;
			if (body.save === true) {
				await ensureSchema();
				const { rows: counted } = await pool.query<{ total: number }>(
					`SELECT count(*)::int AS total FROM scraped_pages WHERE user_id = $1`,
					[caller.sub],
				);
				if ((counted[0]?.total ?? 0) >= MAX_SAVED_PAGES_PER_USER) {
					return jsonError(`Saved page limit of ${MAX_SAVED_PAGES_PER_USER} reached.`, 409);
				}
				const { rows } = await pool.query<{ id: string }>(
					`INSERT INTO scraped_pages (user_id, url, final_url, title, image, markdown)
					 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
					[
						caller.sub,
						target.href,
						page.finalUrl,
						page.title,
						page.image,
						page.markdown,
					],
				);
				savedId = rows[0]?.id;
			}

			return Response.json({
				url: target.href,
				...page,
				...(savedId ? { savedId } : {}),
			});
		} catch (error) {
			if (error instanceof ScrapeError) {
				return jsonError(error.message, error.status);
			}
			if (error instanceof DOMException && error.name === "TimeoutError") {
				return jsonError("The page took longer than 10 seconds to load", 502);
			}
			if (error instanceof TypeError) {
				// fetch() throws a TypeError for DNS failures and refused connections.
				return jsonError("The page could not be reached", 502);
			}
			console.error("[scrape-web-page] request failed:", error);
			return jsonError("Scrape failed", 503);
		}
	},
};
