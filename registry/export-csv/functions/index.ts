import { randomUUID } from "node:crypto";
import {
	DeleteObjectsCommand,
	GetObjectCommand,
	ListObjectsV2Command,
	PutObjectCommand,
	S3Client,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { attachDatabasePool } from "@neon/functions";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import { Pool } from "pg";

// The table to export. USER_COLUMN holds the Neon Auth user id, which is the JWT sub claim.
// Every query filters on it, so a user only ever reads their own rows.
const TABLE = "orders";
const USER_COLUMN = "user_id";
// KEY_COLUMN orders the pages and must be an integer column such as bigserial.
const KEY_COLUMN = "id";
const COLUMNS = ["id", "created_at", "status", "total_cents"];

// Exports up to this many rows come back as CSV in the response. Larger ones are written to the
// bucket and returned as a link. MAX_EXPORT_ROWS caps how much one request can build.
const INLINE_MAX_ROWS = 5000;
const MAX_EXPORT_ROWS = 500_000;
const PAGE_SIZE = 1000;

const BUCKET = "exports";
const LINK_TTL_SECONDS = 3600;
// Each user can export this many times a day (UTC). Anyone who can sign up can call /export.
const DAILY_EXPORTS_PER_USER = 20;

const IDENTIFIER = /^[a-z_][a-z0-9_]*$/;

const pool = new Pool({
	// pg warns about sslmode=require on every connection; verify-full is what it does anyway.
	connectionString: process.env.DATABASE_URL?.replace("sslmode=require", "sslmode=verify-full"),
	max: 5,
});
attachDatabasePool(pool);

let usageTable: Promise<void> | undefined;

// Counts one export against the caller's daily limit. Returns false once it's used up.
async function useDailyLimit(userId: string): Promise<boolean> {
	usageTable ??= pool
		.query(
			`CREATE TABLE IF NOT EXISTS export_usage (
				user_id text NOT NULL,
				day date NOT NULL DEFAULT current_date,
				requests integer NOT NULL,
				PRIMARY KEY (user_id, day)
			)`,
		)
		.then(() => undefined)
		.catch((error) => {
			usageTable = undefined;
			throw error;
		});
	await usageTable;
	const { rows } = await pool.query<{ requests: number }>(
		`INSERT INTO export_usage (user_id, day, requests) VALUES ($1, current_date, 1)
		 ON CONFLICT (user_id, day) DO UPDATE SET requests = export_usage.requests + 1
		 RETURNING requests`,
		[userId],
	);
	return rows[0]!.requests <= DAILY_EXPORTS_PER_USER;
}

let s3: S3Client | undefined;
let jwks: { url: string; keys: JWTVerifyGetKey } | undefined;

function getS3(): S3Client {
	s3 ??= new S3Client({
		forcePathStyle: true,
		requestChecksumCalculation: "WHEN_REQUIRED",
	});
	return s3;
}

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

// Reads the injected Neon Auth variables when a request needs them, so GET / works before auth is
// enabled. Returns null when the variables are missing.
function authConfig(): { issuer: string; jwksUrl: string } | null {
	const base = process.env.NEON_AUTH_BASE_URL;
	const jwksUrl = process.env.NEON_AUTH_JWKS_URL;
	if (!base || !jwksUrl) return null;
	return { issuer: new URL(base).origin, jwksUrl };
}

// Verifies the Managed Better Auth JWT and returns the user id, or null when the token is missing
// or invalid.
async function userIdFrom(request: Request): Promise<string | null> {
	const match = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
	const token = match?.[1]?.trim();
	const config = authConfig();
	if (!token || !config) return null;

	if (!jwks || jwks.url !== config.jwksUrl) {
		jwks = { url: config.jwksUrl, keys: createRemoteJWKSet(new URL(config.jwksUrl)) };
	}

	try {
		const { payload } = await jwtVerify(token, jwks.keys, {
			issuer: config.issuer,
			audience: config.issuer,
			algorithms: ["EdDSA"],
		});
		return typeof payload.sub === "string" && payload.sub.length > 0 ? payload.sub : null;
	} catch {
		return null;
	}
}

function quoteIdentifier(name: string): string {
	if (!IDENTIFIER.test(name)) throw new Error(`Invalid identifier: ${name}`);
	return `"${name}"`;
}

// Quotes a cell when it needs quotes. Text that starts with a formula character gets a leading
// apostrophe, so spreadsheet programs show it as text instead of running it.
function csvCell(value: unknown): string {
	if (value === null || value === undefined) return "";
	let text = value instanceof Date ? value.toISOString() : String(value);
	if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
	return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function csvLines(rows: Record<string, unknown>[]): string {
	return rows.map((row) => COLUMNS.map((column) => csvCell(row[column])).join(",") + "\n").join("");
}

const HEADER = COLUMNS.join(",") + "\n";

async function countRows(userId: string): Promise<number> {
	const { rows } = await pool.query(
		`select count(*)::int as total from ${quoteIdentifier(TABLE)} where ${quoteIdentifier(USER_COLUMN)} = $1`,
		[userId],
	);
	return Number(rows[0]?.total ?? 0);
}

// Keyset pages keep memory flat, and each page is one read-only statement.
async function fetchPage(userId: string, afterKey: unknown, limit: number) {
	const columns = COLUMNS.map(quoteIdentifier).join(", ");
	const { rows } = await pool.query(
		`select ${columns} from ${quoteIdentifier(TABLE)}
		 where ${quoteIdentifier(USER_COLUMN)} = $1
		   and ($2::bigint is null or ${quoteIdentifier(KEY_COLUMN)} > $2::bigint)
		 order by ${quoteIdentifier(KEY_COLUMN)}
		 limit $3`,
		[userId, afterKey, limit],
	);
	return rows as Record<string, unknown>[];
}

async function buildCsv(userId: string, total: number): Promise<string> {
	const parts: string[] = [HEADER];
	let afterKey: unknown = null;
	let fetched = 0;

	while (fetched < total) {
		const page = await fetchPage(userId, afterKey, PAGE_SIZE);
		if (page.length === 0) break;
		parts.push(csvLines(page));
		fetched += page.length;
		afterKey = page[page.length - 1]![KEY_COLUMN];
	}

	return parts.join("");
}

// Deletes the user's earlier exports whose links have expired, so files don't pile up.
async function deleteExpiredExports(prefix: string): Promise<void> {
	const cutoff = Date.now() - LINK_TTL_SECONDS * 1000;
	const { Contents } = await getS3().send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix }));
	const expired = (Contents ?? [])
		.filter((object) => object.Key && object.LastModified && object.LastModified.getTime() < cutoff)
		.map((object) => ({ Key: object.Key! }));
	if (expired.length > 0) {
		await getS3().send(new DeleteObjectsCommand({ Bucket: BUCKET, Delete: { Objects: expired } }));
	}
}

// Writes the export under the user's own prefix, then returns a link that expires.
async function uploadExport(userId: string, csv: string) {
	const safeUser = userId.replace(/[^A-Za-z0-9_-]/g, "");
	const key = `${safeUser}/${randomUUID()}.csv`;

	try {
		await deleteExpiredExports(`${safeUser}/`);
	} catch (error) {
		console.error("[export-csv] could not delete expired exports:", error);
	}

	await getS3().send(
		new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: csv, ContentType: "text/csv" }),
	);

	const downloadUrl = await getSignedUrl(
		getS3(),
		new GetObjectCommand({
			Bucket: BUCKET,
			Key: key,
			ResponseContentDisposition: `attachment; filename="${TABLE}.csv"`,
		}),
		{ expiresIn: LINK_TTL_SECONDS },
	);
	return { key, downloadUrl, expiresIn: LINK_TTL_SECONDS };
}

async function exportCsv(request: Request): Promise<Response> {
	if (!authConfig()) {
		return jsonError(
			"Managed Better Auth is not enabled on this branch. Set auth: true in neon.ts, then deploy",
			503,
		);
	}

	const userId = await userIdFrom(request);
	if (!userId) {
		return Response.json(
			{ error: "Send a Managed Better Auth token as Authorization: Bearer <token>" },
			{ status: 401, headers: { "www-authenticate": "Bearer" } },
		);
	}

	if (!(await useDailyLimit(userId))) {
		return jsonError(`Daily limit of ${DAILY_EXPORTS_PER_USER} exports reached. Try again tomorrow.`, 429);
	}

	const total = await countRows(userId);
	if (total > MAX_EXPORT_ROWS) {
		return jsonError(`This export has ${total} rows, more than the ${MAX_EXPORT_ROWS} limit`, 413);
	}

	const csv = await buildCsv(userId, total);

	if (total <= INLINE_MAX_ROWS) {
		return new Response(csv, {
			headers: {
				"content-type": "text/csv; charset=utf-8",
				"content-disposition": `attachment; filename="${TABLE}.csv"`,
			},
		});
	}

	try {
		const link = await uploadExport(userId, csv);
		return Response.json({ rows: total, format: "csv", ...link });
	} catch (error) {
		console.error("[export-csv] could not write the export:", error);
		return jsonError("Could not write the export to storage", 502);
	}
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
					name: "Export a user's rows as CSV",
					table: TABLE,
					columns: COLUMNS,
					auth: authConfig() ? "enabled" : "not enabled",
					routes: ["GET /export   the signed-in user's rows as CSV (Bearer token)"],
				});
			}

			if (pathname === "/export") {
				if (request.method !== "GET") return jsonError("Use GET", 405);
				return await exportCsv(request);
			}

			return jsonError("Not found", 404);
		} catch (error) {
			console.error("[export-csv] failed:", error);
			return jsonError("The export is unavailable", 503);
		}
	},
};
