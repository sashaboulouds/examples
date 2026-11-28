import { attachDatabasePool, waitUntil } from "@neon/functions";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { Pool } from "pg";

// Sender settings. These match GitHub. For another sender, change them here.
// Shopify, for example: "x-shopify-hmac-sha256", no prefix, base64.
const SIGNATURE_HEADER = "x-hub-signature-256"; // sha256=<hex HMAC-SHA256 of the raw body>
const SIGNATURE_PREFIX = "sha256=";
const SIGNATURE_ENCODING: "hex" | "base64" = "hex";
const DELIVERY_ID_HEADER = "x-github-delivery"; // same value on every retry of one delivery
const EVENT_TYPE_HEADER = "x-github-event";
const MAX_BODY_BYTES = 1_000_000;
const REPLAY_BATCH_SIZE = 50;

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
			`CREATE TABLE IF NOT EXISTS webhook_events (
				delivery_id text PRIMARY KEY,
				event_type text,
				payload jsonb NOT NULL,
				received_at timestamptz NOT NULL DEFAULT now(),
				processed_at timestamptz,
				attempts integer NOT NULL DEFAULT 0,
				last_error text
			);
			ALTER TABLE webhook_events ADD COLUMN IF NOT EXISTS body_hash text;
			CREATE UNIQUE INDEX IF NOT EXISTS webhook_events_body_hash ON webhook_events (body_hash)`,
		)
		.then(() => undefined)
		.catch((error) => {
			schema = undefined;
			throw error;
		});
	return schema;
}

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

function isAuthorized(request: Request, expected: string): boolean {
	const header = request.headers.get("authorization");
	if (!header?.startsWith("Bearer ")) return false;

	const provided = Buffer.from(header.slice("Bearer ".length));
	const secret = Buffer.from(expected);
	return provided.length === secret.length && timingSafeEqual(provided, secret);
}

// Reads the body and stops as soon as it passes maxBytes, so an oversized upload
// without a Content-Length header can't keep the function busy.
async function readBody(request: Request, maxBytes = MAX_BODY_BYTES): Promise<string | null> {
	const declared = Number(request.headers.get("content-length") ?? "0");
	if (Number.isFinite(declared) && declared > maxBytes) return null;
	if (!request.body) return "";

	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > maxBytes) {
			await reader.cancel();
			return null;
		}
		chunks.push(value);
	}
	return Buffer.concat(chunks).toString("utf8");
}

function signatureMatches(rawBody: string, header: string | null, secret: string): boolean {
	if (!header?.startsWith(SIGNATURE_PREFIX)) return false;

	const expected = Buffer.from(
		`${SIGNATURE_PREFIX}${createHmac("sha256", secret).update(rawBody).digest(SIGNATURE_ENCODING)}`,
	);
	const provided = Buffer.from(header);
	return provided.length === expected.length && timingSafeEqual(provided, expected);
}

// Change this function to do something with each event. It runs after the
// 200 response is sent, and again through POST /replay if it throws.
// Log the event type, not the payload: payloads often hold personal data.
async function handleEvent(eventType: string | null, payload: unknown): Promise<void> {
	void payload;
	console.log(`[receive-webhooks] handled ${eventType ?? "event"}`);
}

// Returns false when no event has that delivery ID.
async function processEvent(deliveryId: string): Promise<boolean> {
	const { rows } = await pool.query<{ event_type: string | null; payload: unknown }>(
		`SELECT event_type, payload FROM webhook_events WHERE delivery_id = $1`,
		[deliveryId],
	);
	const row = rows[0];
	if (!row) return false;

	try {
		await handleEvent(row.event_type, row.payload);
		await pool.query(
			`UPDATE webhook_events
			 SET processed_at = now(), attempts = attempts + 1, last_error = NULL
			 WHERE delivery_id = $1`,
			[deliveryId],
		);
		return true;
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		await pool.query(
			`UPDATE webhook_events SET attempts = attempts + 1, last_error = $2 WHERE delivery_id = $1`,
			[deliveryId, message.slice(0, 1000)],
		);
		throw error;
	}
}

async function receive(request: Request): Promise<Response> {
	if (request.method !== "POST") return jsonError("Use POST", 405);

	const secret = process.env.WEBHOOK_SECRET;
	if (!secret) return jsonError("Webhook secret is not configured", 503);

	const rawBody = await readBody(request);
	if (rawBody === null) return jsonError(`Body must be at most ${MAX_BODY_BYTES} bytes`, 413);

	// Check the signature before parsing or writing anything.
	if (!signatureMatches(rawBody, request.headers.get(SIGNATURE_HEADER), secret)) {
		return jsonError("Invalid signature", 401);
	}

	try {
		JSON.parse(rawBody);
	} catch {
		return jsonError("Body must be JSON", 400);
	}

	// A replayed body with a new delivery ID is still a duplicate, so dedupe on both.
	const bodyHash = createHash("sha256").update(rawBody).digest("hex");
	const deliveryId = request.headers.get(DELIVERY_ID_HEADER) ?? bodyHash;
	const eventType = request.headers.get(EVENT_TYPE_HEADER);

	const { rows } = await pool.query<{ delivery_id: string }>(
		`INSERT INTO webhook_events (delivery_id, event_type, payload, body_hash)
		 VALUES ($1, $2, $3::jsonb, $4)
		 ON CONFLICT DO NOTHING
		 RETURNING delivery_id`,
		[deliveryId, eventType, rawBody, bodyHash],
	);

	const inserted = rows.length > 0;
	if (inserted) {
		waitUntil(
			processEvent(deliveryId).catch((error) =>
				console.error("[receive-webhooks] processing failed:", error),
			),
		);
	}

	return Response.json({ received: true, duplicate: !inserted });
}

async function replay(request: Request): Promise<Response> {
	if (request.method !== "POST") return jsonError("Use POST", 405);

	const token = process.env.WEBHOOK_REPLAY_TOKEN;
	if (!token || token.length < 32) return jsonError("Replay is not configured", 503);
	if (!isAuthorized(request, token)) return jsonError("Unauthorized", 401);

	let body: Record<string, unknown>;
	try {
		const raw = await readBody(request, 10_000);
		if (raw === null) return jsonError("Body must be at most 10000 bytes", 413);
		const parsed: unknown = JSON.parse(raw);
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error();
		body = parsed as Record<string, unknown>;
	} catch {
		return jsonError('Send {"deliveryId": "..."} or {"pending": true}', 400);
	}

	let deliveryIds: string[];
	if (typeof body.deliveryId === "string") {
		deliveryIds = [body.deliveryId];
		const { rowCount } = await pool.query(`SELECT 1 FROM webhook_events WHERE delivery_id = $1`, [
			body.deliveryId,
		]);
		if (!rowCount) return jsonError("No stored event has that deliveryId", 404);
	} else if (body.pending === true) {
		const { rows } = await pool.query<{ delivery_id: string }>(
			`SELECT delivery_id FROM webhook_events
			 WHERE processed_at IS NULL
			 ORDER BY received_at
			 LIMIT $1`,
			[REPLAY_BATCH_SIZE],
		);
		deliveryIds = rows.map((row) => row.delivery_id);
	} else {
		return jsonError('Send {"deliveryId": "..."} or {"pending": true}', 400);
	}

	const results: {
		deliveryId: string;
		status: "processed" | "failed" | "not_found";
		error?: string;
	}[] = [];
	for (const deliveryId of deliveryIds) {
		try {
			const found = await processEvent(deliveryId);
			results.push({ deliveryId, status: found ? "processed" : "not_found" });
		} catch (error) {
			results.push({
				deliveryId,
				status: "failed",
				error: error instanceof Error ? error.message : String(error),
			});
		}
	}

	return Response.json({ replayed: results.length, results });
}

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const pathname = url.pathname.replace(/\/{2,}/g, "/");

		try {
			if (pathname === "/") {
				return Response.json({
					name: "Receive webhooks and store them in Postgres",
					routes: [
						"POST /webhook (signed by the sender)",
						'POST /replay (Authorization: Bearer <WEBHOOK_REPLAY_TOKEN>, body {"deliveryId"} or {"pending": true})',
					],
				});
			}

			if (pathname === "/webhook" || pathname === "/replay") {
				await ensureSchema();
				return pathname === "/webhook" ? await receive(request) : await replay(request);
			}

			return jsonError("Not found", 404);
		} catch (error) {
			console.error("[receive-webhooks] failed:", error);
			return jsonError("Webhook store unavailable", 503);
		}
	},
};
