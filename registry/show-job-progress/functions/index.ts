import { randomUUID, timingSafeEqual } from "node:crypto";
import { attachDatabasePool, waitUntil } from "@neon/functions";
import { createRealtime, rawSql } from "@neon/realtime/server";
import { Pool } from "pg";

const MIN_TOKEN_LENGTH = 32;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_STEPS = 200;
const MAX_DELAY_MS = 5_000;
// waitUntil work stops after 15 minutes, so keep a whole job (steps x delayMs) under 14.
const MAX_JOB_MS = 14 * 60 * 1000;
const MAX_KIND = 40;

const ROUTES = {
	"GET /": "This route index.",
	"POST /jobs":
		"Starts a job and returns 202 at once. The job runs after the response and writes its progress to the jobs table. Takes { kind, steps, delayMs, id }, all optional.",
	"POST /jobs/subscribe":
		"Returns a sealed live query for one job's row. Takes { id }. Subscribe to it with the Realtime client to get each progress update.",
};

const PROGRESS_SQL = `SELECT id, kind, status, progress, message, updated_at
FROM jobs
WHERE id = $1`;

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
			CREATE TABLE IF NOT EXISTS jobs (
				id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
				kind text NOT NULL DEFAULT 'job',
				status text NOT NULL DEFAULT 'queued',
				progress integer NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
				message text NOT NULL DEFAULT '',
				created_at timestamptz NOT NULL DEFAULT now(),
				updated_at timestamptz NOT NULL DEFAULT now()
			)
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

// Backend callers send the shared token. Neon Function URLs are public, so every route needs it.
// Returns a Response when the request must stop, or null when the token matches.
function checkToken(request: Request): Response | null {
	const expected = process.env.JOBS_FUNCTION_TOKEN ?? "";
	if (expected.length < MIN_TOKEN_LENGTH) {
		return json(
			{ error: `Set JOBS_FUNCTION_TOKEN to a random value of at least ${MIN_TOKEN_LENGTH} characters, then redeploy` },
			503,
		);
	}
	const match = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
	const provided = Buffer.from(match?.[1]?.trim() ?? "");
	const secret = Buffer.from(expected);
	if (provided.length === secret.length && timingSafeEqual(provided, secret)) return null;
	return json({ error: "Send Authorization: Bearer <JOBS_FUNCTION_TOKEN>" }, 401, { "www-authenticate": "Bearer" });
}

function json(body: unknown, status = 200, headers?: HeadersInit): Response {
	return Response.json(body, { status, headers });
}

// An empty body is {}. A body that isn't a JSON object returns null, so the caller can reject it
// instead of starting a job with defaults.
async function readJson(request: Request): Promise<Record<string, unknown> | null> {
	const raw = (await request.text()).trim();
	if (!raw) return {};
	try {
		const body: unknown = JSON.parse(raw);
		return typeof body === "object" && body !== null && !Array.isArray(body)
			? (body as Record<string, unknown>)
			: null;
	} catch {
		return null;
	}
}

function wholeNumber(value: unknown, fallback: number, min: number, max: number): number | null {
	if (value === undefined) return fallback;
	if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) return null;
	return value;
}

// The work. Replace doStep with your crawl, import, or document processing, and keep the
// progress updates in runJob so the subscribed app keeps moving.
async function doStep(step: number, total: number, delayMs: number): Promise<string> {
	await new Promise((resolve) => setTimeout(resolve, delayMs));
	return `Processed item ${step} of ${total}`;
}

async function runJob(id: string, steps: number, delayMs: number): Promise<void> {
	const db = getPool();
	try {
		for (let step = 1; step <= steps; step++) {
			const message = await doStep(step, steps, delayMs);
			// Hold 100 back until the job finishes, so the bar doesn't read 100 before the status changes.
			const progress = Math.min(99, Math.floor((step / steps) * 100));
			await db.query(
				"UPDATE jobs SET progress = $2, message = $3, updated_at = now() WHERE id = $1",
				[id, progress, message],
			);
		}
		await db.query(
			"UPDATE jobs SET status = 'done', progress = 100, message = 'Finished', updated_at = now() WHERE id = $1",
			[id],
		);
	} catch (error) {
		console.error(`[show-job-progress] job ${id} failed:`, error);
		await db
			.query(
				"UPDATE jobs SET status = 'failed', message = 'The job stopped before it finished', updated_at = now() WHERE id = $1",
				[id],
			)
			.catch((updateError) => console.error(`[show-job-progress] could not mark ${id} failed:`, updateError));
	}
}

async function startJob(request: Request): Promise<Response> {
	const denied = checkToken(request);
	if (denied) return denied;

	const body = await readJson(request);
	if (!body) return json({ error: "Send a JSON object body, or no body for the defaults" }, 400);
	const id = body.id === undefined ? randomUUID() : typeof body.id === "string" && UUID.test(body.id) ? body.id : null;
	const kind = body.kind === undefined ? "import" : typeof body.kind === "string" ? body.kind.trim() : "";
	const steps = wholeNumber(body.steps, 20, 1, MAX_STEPS);
	const delayMs = wholeNumber(body.delayMs, 250, 0, MAX_DELAY_MS);
	if (!id) return json({ error: "id must be a UUID" }, 400);
	if (!kind || kind.length > MAX_KIND) return json({ error: `kind must be 1 to ${MAX_KIND} characters` }, 400);
	if (steps === null) return json({ error: `steps must be a whole number from 1 to ${MAX_STEPS}` }, 400);
	if (delayMs === null) return json({ error: `delayMs must be a whole number from 0 to ${MAX_DELAY_MS}` }, 400);
	if (steps * delayMs > MAX_JOB_MS) {
		return json({ error: `steps x delayMs must be at most ${MAX_JOB_MS} ms (14 minutes)` }, 400);
	}

	await ensureTable();
	const { rowCount } = await getPool().query(
		"INSERT INTO jobs (id, kind, status, message) VALUES ($1, $2, 'running', 'Starting') ON CONFLICT (id) DO NOTHING",
		[id, kind],
	);
	if (rowCount === 0) return json({ error: "A job with that id already exists" }, 409);

	// The job keeps running after this response. Progress reaches subscribers through Realtime.
	waitUntil(runJob(id, steps, delayMs));
	return json({ id, status: "running", steps }, 202);
}

async function subscribeToJob(request: Request): Promise<Response> {
	const denied = checkToken(request);
	if (denied) return denied;

	const body = await readJson(request);
	const id = body && typeof body.id === "string" && UUID.test(body.id) ? body.id : null;
	if (!id) return json({ error: "Send a JSON body with the job id as a UUID" }, 400);

	await ensureTable();
	const sealed = await getRealtime().seal({ query: rawSql(PROGRESS_SQL, [id]) });
	return json(sealed);
}

export default {
	async fetch(request: Request): Promise<Response> {
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const pathname = new URL(request.url).pathname.replace(/\/{2,}/g, "/");

		if (pathname === "/") {
			if (request.method !== "GET") return new Response(null, { status: 405, headers: { Allow: "GET" } });
			return json({
				name: "Job progress with Neon Realtime",
				table: "jobs",
				realtimeConfigured: (process.env.NEON_REALTIME_SECRET ?? "").length > 0,
				routes: ROUTES,
			});
		}

		const handlers: Record<string, (request: Request) => Promise<Response>> = {
			"/jobs": startJob,
			"/jobs/subscribe": subscribeToJob,
		};
		const handler = handlers[pathname];
		if (!handler) return json({ error: "Not found", routes: ROUTES }, 404);
		if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });

		try {
			return await handler(request);
		} catch (error) {
			console.error(`[show-job-progress] ${pathname} failed:`, error);
			return json({ error: "Could not complete the request" }, 502);
		}
	},
};
