import { attachDatabasePool } from "@neon/functions";
import { createHash, timingSafeEqual } from "node:crypto";
import { Pool } from "pg";

// Spam controls. A honeypot field is hidden from people and left empty by them,
// so any value in it marks the request as a bot.
const HONEYPOT_FIELD = "website";
// Per-IP, per-address, and whole-form limits. All are fixed windows.
const IP_LIMIT = 10;
const IP_WINDOW_SECONDS = 600;
const EMAIL_LIMIT = 5;
const EMAIL_WINDOW_SECONDS = 600;
const FORM_LIMIT = 200;
const FORM_WINDOW_SECONDS = 3600;

const MAX_BODY_BYTES = 20_000;
const MAX_EMAIL_LENGTH = 254;
const MAX_NAME_LENGTH = 200;
const MAX_MESSAGE_LENGTH = 5_000;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const pool = new Pool({
	// pg warns about sslmode=require on every connection; verify-full is what it does anyway.
	connectionString: process.env.DATABASE_URL?.replace("sslmode=require", "sslmode=verify-full"),
	max: 5,
});
attachDatabasePool(pool);

let schema: Promise<void> | undefined;

function ensureSchema(): Promise<void> {
	schema ??= pool
		.query(
			`CREATE TABLE IF NOT EXISTS form_submissions (
				id bigserial PRIMARY KEY,
				email text NOT NULL,
				name text,
				message text,
				created_at timestamptz NOT NULL DEFAULT now(),
				notified_at timestamptz
			);
			CREATE TABLE IF NOT EXISTS rate_limit_counters (
				key text PRIMARY KEY,
				window_start timestamptz NOT NULL,
				count integer NOT NULL
			)`,
		)
		.then(() => undefined)
		.catch((error) => {
			schema = undefined;
			throw error;
		});
	return schema;
}

function jsonError(message: string, status: number, headers?: Record<string, string>): Response {
	return Response.json({ error: message }, { status, headers });
}

// Origins allowed to post from a browser, from ALLOWED_ORIGINS (comma-separated).
// Empty means any origin, which is fine for testing but not for a live site.
function allowedOrigins(): string[] {
	return (process.env.ALLOWED_ORIGINS ?? "")
		.split(",")
		.map((origin) => origin.trim().replace(/\/+$/, ""))
		.filter(Boolean);
}

function corsHeaders(request: Request): Record<string, string> | null {
	const origin = request.headers.get("origin");
	const allowed = allowedOrigins();
	if (!origin) return {};
	if (allowed.length > 0 && !allowed.includes(origin)) return null;
	return {
		"access-control-allow-origin": allowed.length > 0 ? origin : "*",
		"access-control-allow-methods": "POST, OPTIONS",
		"access-control-allow-headers": "content-type, authorization",
		"access-control-max-age": "86400",
		vary: "origin",
	};
}

function clientIp(request: Request): string | null {
	const forwarded = request.headers.get("x-forwarded-for");
	const ip = forwarded?.split(",")[0]?.trim() || request.headers.get("x-real-ip")?.trim();
	return ip || null;
}

function isAuthorized(request: Request, expected: string): boolean {
	const header = request.headers.get("authorization");
	if (!header?.startsWith("Bearer ")) return false;

	const provided = Buffer.from(header.slice("Bearer ".length));
	const secret = Buffer.from(expected);
	return provided.length === secret.length && timingSafeEqual(provided, secret);
}

async function readJsonObject(request: Request): Promise<Record<string, unknown> | null> {
	const declared = Number(request.headers.get("content-length") ?? "0");
	if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return null;

	const text = await request.text();
	if (Buffer.byteLength(text) > MAX_BODY_BYTES) return null;

	// A plain HTML <form> posts URL-encoded fields; fetch() usually sends JSON.
	const type = request.headers.get("content-type") ?? "";
	if (type.startsWith("application/x-www-form-urlencoded")) {
		return Object.fromEntries(new URLSearchParams(text));
	}

	try {
		const body: unknown = JSON.parse(text);
		return typeof body === "object" && body !== null && !Array.isArray(body)
			? (body as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

type Submission = { email: string; name: string | null; message: string | null };

// Returns the trimmed text, null when empty or missing, or undefined when the value is not a string within max.
function optionalText(value: unknown, max: number): string | null | undefined {
	if (value === undefined || value === null || value === "") return null;
	if (typeof value !== "string" || value.length > max) return undefined;
	return value.trim() || null;
}

function validate(body: Record<string, unknown>): Submission | string {
	const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
	if (!email || email.length > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.test(email)) {
		return "Enter a valid email address";
	}

	const name = optionalText(body.name, MAX_NAME_LENGTH);
	if (name === undefined) return `name must be a string of at most ${MAX_NAME_LENGTH} characters`;

	const message = optionalText(body.message, MAX_MESSAGE_LENGTH);
	if (message === undefined) {
		return `message must be a string of at most ${MAX_MESSAGE_LENGTH} characters`;
	}

	return { email, name, message };
}

// Fixed-window counter, the same upsert as rate-limit-postgres. Returns false
// once the count in the current window passes the limit.
async function allow(
	key: string,
	limit: number,
	windowSeconds: number,
): Promise<{ ok: boolean; retryAfter: number }> {
	const now = Date.now();
	const windowStart = new Date(Math.floor(now / 1000 / windowSeconds) * windowSeconds * 1000);
	const { rows } = await pool.query<{ count: number }>(
		`INSERT INTO rate_limit_counters (key, window_start, count)
		 VALUES ($1, $2, 1)
		 ON CONFLICT (key) DO UPDATE SET
		   count = CASE
		     WHEN rate_limit_counters.window_start = EXCLUDED.window_start
		     THEN rate_limit_counters.count + 1
		     ELSE 1
		   END,
		   window_start = EXCLUDED.window_start
		 RETURNING count`,
		[`form:${key}`, windowStart],
	);
	const retryAfter = Math.max(
		1,
		Math.ceil((windowStart.getTime() + windowSeconds * 1000 - now) / 1000),
	);
	// Now and then, drop counters from old windows so the table stays small.
	if (Math.random() < 0.01) {
		await pool.query(`DELETE FROM rate_limit_counters WHERE window_start < now() - interval '1 day'`);
	}
	return { ok: rows[0]!.count <= limit, retryAfter };
}

// Reads the whole-form counter without adding to it, so rejected requests don't use up the form's limit.
async function formCount(windowSeconds: number): Promise<{ count: number; retryAfter: number }> {
	const now = Date.now();
	const windowStart = new Date(Math.floor(now / 1000 / windowSeconds) * windowSeconds * 1000);
	const { rows } = await pool.query<{ count: number }>(
		`SELECT count FROM rate_limit_counters WHERE key = 'form:all' AND window_start = $1`,
		[windowStart],
	);
	const retryAfter = Math.max(1, Math.ceil((windowStart.getTime() + windowSeconds * 1000 - now) / 1000));
	return { count: rows[0]?.count ?? 0, retryAfter };
}

// Counter keys hold a hash, not the address itself.
function hashKey(value: string): string {
	return createHash("sha256").update(value).digest("hex").slice(0, 32);
}

// Slack reads <, >, and & as formatting (<!channel> pings everyone), so escape them.
function slackEscape(value: string): string {
	return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function tooMany(retryAfter: number, cors: Record<string, string>): Response {
	return jsonError("Too many submissions. Try again later.", 429, { ...cors, "retry-after": String(retryAfter) });
}

// The one place that talks to Slack. Swap this for another channel if you like.
async function notify(submission: Submission, id: string): Promise<boolean> {
	const url = process.env.SLACK_WEBHOOK_URL;
	if (!url) return false;

	const lines = [
		`*New form submission* (${id})`,
		`Email: ${slackEscape(submission.email)}`,
		submission.name ? `Name: ${slackEscape(submission.name)}` : null,
		submission.message ? `Message: ${slackEscape(submission.message)}` : null,
	].filter(Boolean);

	try {
		const res = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ text: lines.join("\n") }),
			signal: AbortSignal.timeout(5_000),
		});
		return res.ok;
	} catch (error) {
		console.error("[handle-form-submissions] Slack notification failed:", error);
		return false;
	}
}

async function submit(request: Request, cors: Record<string, string>): Promise<Response> {
	if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
	if (request.method !== "POST") return jsonError("Use POST", 405, cors);

	// With FORM_SUBMIT_TOKEN set, only your server can submit. Without it, browsers post directly.
	const token = process.env.FORM_SUBMIT_TOKEN;
	if (token) {
		if (token.length < 32) return jsonError("FORM_SUBMIT_TOKEN must be at least 32 characters", 503, cors);
		if (!isAuthorized(request, token)) {
			return jsonError("Unauthorized", 401, { ...cors, "www-authenticate": "Bearer" });
		}
	}

	const body = await readJsonObject(request);
	if (!body) return jsonError(`Send a JSON object or form fields, at most ${MAX_BODY_BYTES} bytes`, 400, cors);

	const trap = body[HONEYPOT_FIELD];
	if (trap !== undefined && trap !== null && trap !== "") {
		return jsonError("Submission rejected", 400, cors);
	}

	const submission = validate(body);
	if (typeof submission === "string") return jsonError(submission, 400, cors);

	await ensureSchema();

	// Check the narrow limits first and stop at the first one that blocks, so a flood from one
	// address only uses up that address's limit. The whole-form limit counts accepted submissions only.
	const ip = clientIp(request);
	if (ip) {
		const byIp = await allow(`ip:${hashKey(ip)}`, IP_LIMIT, IP_WINDOW_SECONDS);
		if (!byIp.ok) return tooMany(byIp.retryAfter, cors);
	}
	const byEmail = await allow(`email:${hashKey(submission.email)}`, EMAIL_LIMIT, EMAIL_WINDOW_SECONDS);
	if (!byEmail.ok) return tooMany(byEmail.retryAfter, cors);
	const form = await formCount(FORM_WINDOW_SECONDS);
	if (form.count >= FORM_LIMIT) return tooMany(form.retryAfter, cors);

	const { rows } = await pool.query<{ id: string }>(
		`INSERT INTO form_submissions (email, name, message) VALUES ($1, $2, $3) RETURNING id`,
		[submission.email, submission.name, submission.message],
	);
	const id = rows[0]!.id;
	await allow("all", FORM_LIMIT, FORM_WINDOW_SECONDS);

	const notified = await notify(submission, id);
	if (notified) {
		await pool.query(`UPDATE form_submissions SET notified_at = now() WHERE id = $1`, [id]);
	}

	return Response.json({ id: Number(id), stored: true, notified }, { status: 201, headers: cors });
}

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const pathname = url.pathname.replace(/\/{2,}/g, "/");

		try {
			if (pathname === "/") {
				return Response.json({
					name: "Store form submissions and notify Slack",
					routes: [
						"POST /submit (body {email, name?, message?} as JSON or form fields; Authorization: Bearer <FORM_SUBMIT_TOKEN> when that is set)",
					],
				});
			}

			if (pathname === "/submit") {
				const cors = corsHeaders(request);
				if (!cors) return jsonError("Origin not allowed", 403);
				return await submit(request, cors);
			}

			return jsonError("Not found", 404);
		} catch (error) {
			console.error("[handle-form-submissions] failed:", error);
			return jsonError("Form store unavailable", 503);
		}
	},
};
