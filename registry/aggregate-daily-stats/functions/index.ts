import { timingSafeEqual } from "node:crypto";
import { attachDatabasePool } from "@neon/functions";
import { parseTriggerDelivery } from "@neon/functions/triggers";
import { Pool } from "pg";

// The rollup reads orders(created_at timestamptz, total_cents integer). Change the query if
// your table or columns differ. Each run recomputes the whole day and overwrites its row, so
// running it again for the same day leaves one correct row.
const ROLLUP_SQL = `
	insert into daily_stats (day, orders, revenue_cents, updated_at)
	select $1::date, count(*)::int, coalesce(sum(total_cents), 0)::bigint, now()
	from orders
	where created_at >= $2::timestamptz and created_at < $3::timestamptz
	on conflict (day) do update set
		orders = excluded.orders,
		revenue_cents = excluded.revenue_cents,
		updated_at = excluded.updated_at
`;

const CREATE_TABLE_SQL = `
	create table if not exists daily_stats (
		day date primary key,
		orders integer not null,
		revenue_cents bigint not null,
		updated_at timestamptz not null
	)
`;

const MIN_TOKEN_LENGTH = 32;
const MAX_STATS_DAYS = 366;
const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

const pool = new Pool({
	// pg warns about sslmode=require on every connection; verify-full is what it does anyway.
	connectionString: process.env.DATABASE_URL?.replace("sslmode=require", "sslmode=verify-full"),
	max: 5,
});
attachDatabasePool(pool);

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

// Days are UTC calendar days, written as YYYY-MM-DD.
function utcDay(date: Date): string {
	return date.toISOString().slice(0, 10);
}

function parseDay(value: unknown): string | null {
	if (typeof value !== "string" || !DAY_PATTERN.test(value)) return null;
	const time = Date.parse(`${value}T00:00:00Z`);
	if (!Number.isFinite(time) || utcDay(new Date(time)) !== value) return null;
	return value;
}

// A schedule that runs shortly after midnight UTC rolls up the day that just ended.
function previousDayOf(scheduledAt: Date): string {
	return utcDay(new Date(scheduledAt.getTime() - 24 * 60 * 60 * 1000));
}

function yesterday(): string {
	return previousDayOf(new Date());
}

// Recompute one UTC day in a single transaction. The upsert keeps one row per day.
async function rollupDay(
	day: string,
): Promise<{ day: string; orders: number; revenue_cents: number }> {
	const start = new Date(`${day}T00:00:00Z`);
	const end = new Date(start.getTime() + 24 * 60 * 60 * 1000);

	const client = await pool.connect();
	try {
		await client.query("begin");
		await client.query(CREATE_TABLE_SQL);
		await client.query(ROLLUP_SQL, [day, start.toISOString(), end.toISOString()]);
		const { rows } = await client.query(
			"select to_char(day, 'YYYY-MM-DD') as day, orders, revenue_cents from daily_stats where day = $1::date",
			[day],
		);
		await client.query("commit");

		const row = rows[0];
		return { day: row.day, orders: Number(row.orders), revenue_cents: Number(row.revenue_cents) };
	} catch (error) {
		await client.query("rollback").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

// Token check for routes that callers reach directly. Compares in constant time.
function checkToken(request: Request): Response | null {
	const expected = process.env.STATS_FUNCTION_TOKEN ?? "";
	if (expected.length < MIN_TOKEN_LENGTH) {
		return jsonError(
			`Set STATS_FUNCTION_TOKEN to a random value of at least ${MIN_TOKEN_LENGTH} characters, for example from openssl rand -hex 32, then redeploy`,
			503,
		);
	}

	const match = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
	const provided = Buffer.from(match?.[1]?.trim() ?? "");
	const secret = Buffer.from(expected);
	if (provided.length === secret.length && timingSafeEqual(provided, secret)) return null;

	return Response.json(
		{ error: "Send Authorization: Bearer <STATS_FUNCTION_TOKEN>" },
		{ status: 401, headers: { "www-authenticate": "Bearer" } },
	);
}

// POST /rollup runs from a schedule trigger, or by hand with the token and an optional date.
// Neon strips X-Neon-* headers from public requests, so a trigger delivery is identified by its
// header and checked by parseTriggerDelivery.
async function rollup(request: Request): Promise<Response> {
	let day: string;

	if (request.headers.has("x-neon-trigger-invocation-id")) {
		const delivery = await parseTriggerDelivery(request);
		if (!delivery.ok) {
			const status = delivery.error === "invalid_body" ? 400 : 401;
			return jsonError(delivery.error, status);
		}
		if (delivery.invocation.type !== "schedule") {
			return jsonError("Attach this route to a schedule trigger", 400);
		}
		day = previousDayOf(new Date(delivery.invocation.data.scheduledAt));
	} else {
		const denied = checkToken(request);
		if (denied) return denied;

		// An empty body rolls up yesterday. Anything else must be { "date": "YYYY-MM-DD" }, so a typo
		// doesn't silently roll up the wrong day.
		const raw = (await request.text()).trim();
		let body: { date?: unknown } = {};
		if (raw) {
			try {
				body = JSON.parse(raw);
			} catch {
				return jsonError('Send an empty body, or {"date": "YYYY-MM-DD"}', 400);
			}
			if (typeof body !== "object" || body === null || Array.isArray(body) || Object.keys(body).some((key) => key !== "date")) {
				return jsonError('Send an empty body, or {"date": "YYYY-MM-DD"}', 400);
			}
		}
		if (body.date === undefined) {
			day = yesterday();
		} else {
			const parsed = parseDay(body.date);
			if (!parsed) return jsonError("Send a date as YYYY-MM-DD, for example 2026-01-31", 400);
			day = parsed;
		}
	}

	return Response.json({ ok: true, ...(await rollupDay(day)) });
}

async function stats(url: URL): Promise<Response> {
	const from = parseDay(url.searchParams.get("from"));
	const to = parseDay(url.searchParams.get("to"));
	if (!from || !to) {
		return jsonError(
			"Pass from and to as YYYY-MM-DD, for example ?from=2026-01-01&to=2026-01-31",
			400,
		);
	}

	const days = (Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86_400_000;
	if (days < 0 || days >= MAX_STATS_DAYS) {
		return jsonError(
			`Ask for a range of 0 to ${MAX_STATS_DAYS - 1} days, with from on or before to`,
			400,
		);
	}

	const { rows } = await pool.query(
		`select to_char(day, 'YYYY-MM-DD') as day, orders, revenue_cents
		 from daily_stats
		 where day between $1::date and $2::date
		 order by day`,
		[from, to],
	);

	return Response.json({
		from,
		to,
		days: rows.map((row) => ({
			day: row.day,
			orders: Number(row.orders),
			revenue_cents: Number(row.revenue_cents),
		})),
	});
}

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const pathname = url.pathname.replace(/\/{2,}/g, "/");

		try {
			if (pathname === "/") {
				if (request.method !== "GET") return jsonError("Use GET", 405);

				return Response.json({
					name: "Roll up daily stats in Postgres",
					table: "daily_stats",
					routes: [
						"POST /rollup   recompute one UTC day (schedule trigger, or Bearer token with an optional date)",
						"GET /stats     return daily rows for from and to (Bearer token)",
					],
				});
			}

			if (pathname === "/rollup") {
				if (request.method !== "POST") return jsonError("Use POST", 405);
				return await rollup(request);
			}

			if (pathname === "/stats") {
				if (request.method !== "GET") return jsonError("Use GET", 405);
				const denied = checkToken(request);
				if (denied) return denied;
				return await stats(url);
			}

			return jsonError("Not found", 404);
		} catch (error) {
			console.error("[aggregate-daily-stats] failed:", error);
			return jsonError("Stats are unavailable", 503);
		}
	},
};
