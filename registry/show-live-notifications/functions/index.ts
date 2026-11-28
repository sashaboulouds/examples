import { timingSafeEqual } from "node:crypto";
import { attachDatabasePool } from "@neon/functions";
import { createRealtime, rawSql } from "@neon/realtime/server";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { Pool } from "pg";

const MIN_TOKEN_LENGTH = 32;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const USER_ID = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_TITLE = 200;
const MAX_BODY = 2_000;

const ROUTES = {
	"GET /": "This route index.",
	"POST /notify": "Backend only. Takes { userId, title, body } and inserts an unread notification.",
	"POST /subscribe": "Signed-in user only. Returns a sealed live query for the caller's unread notifications.",
	"POST /mark-read": "Signed-in user only. Takes { id } and marks one of the caller's notifications as read.",
};

const UNREAD_SQL = `SELECT id, user_id, title, body, created_at, read_at
FROM notifications
WHERE user_id = $1 AND read_at IS NULL
ORDER BY created_at DESC
LIMIT 50`;

let pool: Pool | undefined;
let tableReady: Promise<void> | undefined;
function getPool(): Pool {
	if (!pool) {
		pool = new Pool({
			// Neon URLs say sslmode=require. verify-full keeps the same checks and avoids a pg warning.
			connectionString: process.env.DATABASE_URL?.replace("sslmode=require", "sslmode=verify-full"),
			max: 3,
		});
		attachDatabasePool(pool);
	}
	return pool;
}

// Creates the table on first use. Realtime needs a primary key and no row-level security.
function ensureTable(): Promise<void> {
	tableReady ??= getPool()
		.query(`
			CREATE TABLE IF NOT EXISTS notifications (
				id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
				user_id text NOT NULL,
				title text NOT NULL,
				body text NOT NULL DEFAULT '',
				created_at timestamptz NOT NULL DEFAULT now(),
				read_at timestamptz
			);
			CREATE INDEX IF NOT EXISTS notifications_unread_idx
				ON notifications (user_id, created_at DESC) WHERE read_at IS NULL;
		`)
		.then(() => undefined)
		.catch((error) => {
			tableReady = undefined;
			throw error;
		});
	return tableReady;
}

// The SDK seals queries locally. Create it on first use so a missing secret fails one request.
let realtime: ReturnType<typeof createRealtime> | undefined;
function getRealtime() {
	if (!realtime) {
		const secret = process.env.NEON_REALTIME_SECRET;
		if (!secret) throw new Error("Set NEON_REALTIME_SECRET as a function environment variable");
		const dbUrl = process.env.DATABASE_URL;
		if (!dbUrl) throw new Error("DATABASE_URL is not set. Enable Postgres on this branch.");
		realtime = createRealtime({ secret, db: new URL(dbUrl).pathname.slice(1) });
	}
	return realtime;
}

let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;
let jwksUrlInUse: string | undefined;

// Returns the verified user id, or null when the token is missing or invalid.
async function verifyUser(request: Request): Promise<string | null> {
	const authUrl = process.env.NEON_AUTH_BASE_URL;
	const jwksUrl = process.env.NEON_AUTH_JWKS_URL;
	if (!authUrl || !jwksUrl) throw new Error("Managed Better Auth is not enabled on this branch");

	const authorization = request.headers.get("authorization") ?? "";
	const token = authorization.startsWith("Bearer ") ? authorization.slice("Bearer ".length) : "";
	if (!token) return null;

	if (!jwks || jwksUrlInUse !== jwksUrl) {
		jwks = createRemoteJWKSet(new URL(jwksUrl));
		jwksUrlInUse = jwksUrl;
	}
	const issuer = new URL(authUrl).origin;
	try {
		const { payload } = await jwtVerify(token, jwks, {
			issuer,
			audience: issuer,
			algorithms: ["EdDSA"],
		});
		return typeof payload.sub === "string" && USER_ID.test(payload.sub) ? payload.sub : null;
	} catch {
		return null;
	}
}

// Backend callers send the shared token. Neon Function URLs are public, so every write needs it.
function hasSharedToken(request: Request): boolean {
	const expected = process.env.NOTIFY_FUNCTION_TOKEN ?? "";
	if (expected.length < MIN_TOKEN_LENGTH) return false;
	const match = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
	const provided = Buffer.from(match?.[1]?.trim() ?? "");
	const secret = Buffer.from(expected);
	return provided.length === secret.length && timingSafeEqual(provided, secret);
}

function json(body: unknown, status = 200, headers?: HeadersInit): Response {
	return Response.json(body, { status, headers });
}

function unauthorized(): Response {
	return json({ error: "Unauthorized" }, 401, { "www-authenticate": "Bearer" });
}

async function readJson(request: Request): Promise<Record<string, unknown> | null> {
	try {
		const body: unknown = await request.json();
		return typeof body === "object" && body !== null && !Array.isArray(body)
			? (body as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

async function notify(request: Request): Promise<Response> {
	if (!hasSharedToken(request)) {
		if ((process.env.NOTIFY_FUNCTION_TOKEN ?? "").length < MIN_TOKEN_LENGTH) {
			return json({ error: "Set NOTIFY_FUNCTION_TOKEN to a random value of at least 32 characters, then redeploy" }, 503);
		}
		return unauthorized();
	}

	const body = await readJson(request);
	const userId = typeof body?.userId === "string" ? body.userId : "";
	const title = typeof body?.title === "string" ? body.title.trim() : "";
	const text = typeof body?.body === "string" ? body.body.trim() : "";
	if (!USER_ID.test(userId)) return json({ error: "userId must be the Better Auth user id" }, 400);
	if (!title || title.length > MAX_TITLE) return json({ error: `title must be 1 to ${MAX_TITLE} characters` }, 400);
	if (text.length > MAX_BODY) return json({ error: `body must be at most ${MAX_BODY} characters` }, 400);

	await ensureTable();
	const { rows } = await getPool().query<{ id: string; txid: string }>(
		`INSERT INTO notifications (user_id, title, body)
		 VALUES ($1, $2, $3)
		 RETURNING id, pg_current_xact_id()::text AS txid`,
		[userId, title, text],
	);
	return json({ id: rows[0]!.id, txid: rows[0]!.txid }, 201);
}

async function subscribe(request: Request): Promise<Response> {
	const userId = await verifyUser(request);
	if (!userId) return unauthorized();

	await ensureTable();
	const sealed = await getRealtime().seal({ query: rawSql(UNREAD_SQL, [userId]) });
	return json(sealed);
}

async function markRead(request: Request): Promise<Response> {
	const userId = await verifyUser(request);
	if (!userId) return unauthorized();

	const body = await readJson(request);
	const id = typeof body?.id === "string" ? body.id : "";
	if (!UUID.test(id)) return json({ error: "Send a JSON body with the notification id" }, 400);

	await ensureTable();
	// Only the owner's unread row changes. Realtime then drops it from the sealed query's result.
	const { rows } = await getPool().query<{ txid: string }>(
		`UPDATE notifications SET read_at = now()
		 WHERE id = $1 AND user_id = $2 AND read_at IS NULL
		 RETURNING pg_current_xact_id()::text AS txid`,
		[id, userId],
	);
	if (rows.length === 0) return json({ error: "No unread notification with that id" }, 404);
	return json({ id, txid: rows[0]!.txid });
}

export default {
	async fetch(request: Request): Promise<Response> {
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const pathname = new URL(request.url).pathname.replace(/\/{2,}/g, "/");

		if (pathname === "/") {
			if (request.method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
			return json({
				name: "Live notifications with Neon Realtime",
				table: "notifications",
				realtimeConfigured: (process.env.NEON_REALTIME_SECRET ?? "").length > 0,
				routes: ROUTES,
			});
		}

		const handlers: Record<string, { method: string; run: (request: Request) => Promise<Response> }> = {
			"/notify": { method: "POST", run: notify },
			"/subscribe": { method: "POST", run: subscribe },
			"/mark-read": { method: "POST", run: markRead },
		};
		const handler = handlers[pathname];
		if (!handler) return json({ error: "Not found", routes: ROUTES }, 404);
		if (request.method !== handler.method) {
			return new Response(null, { status: 405, headers: { Allow: handler.method } });
		}

		try {
			return await handler.run(request);
		} catch (error) {
			console.error(`[show-live-notifications] ${pathname} failed:`, error);
			return json({ error: "Could not complete the request" }, 502);
		}
	},
};
