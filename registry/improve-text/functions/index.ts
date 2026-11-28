import { attachDatabasePool } from "@neon/functions";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import OpenAI from "openai";
import { Pool } from "pg";

// Change the model here. Any chat model in the AI Gateway catalog works.
const MODEL = "gpt-5-mini";

// Spending limits. Anyone who can sign up can call these routes, so each user gets a daily
// request budget, and each reply has a token cap.
const DAILY_REQUESTS_PER_USER = 50;
const MAX_OUTPUT_TOKENS = 4_000;

// Edit the prompts here. Each route sends its system prompt and the caller's text.
const TONES = ["neutral", "formal", "friendly", "confident", "casual"] as const;
type Tone = (typeof TONES)[number];

const PROMPTS = {
	rewrite: (options: { tone: Tone }) =>
		`Rewrite the user's text in a ${options.tone} tone. Keep the meaning, facts, names, and numbers. Return only the rewritten text.`,
	proofread: () =>
		"Correct spelling, grammar, punctuation, and typos in the user's text. Change as little as possible and keep the author's voice. Return only the corrected text.",
	shorten: () =>
		"Make the user's text shorter while keeping every key point. Remove repetition and filler. Return only the shortened text.",
	simplify: () =>
		"Rewrite the user's text in plain language for a general reader. Use short sentences, common words, and active voice. Keep the meaning. Return only the rewritten text.",
	translate: (options: { language: string }) =>
		`Translate the user's text into the language named "${options.language}". If that is not the name of a language, reply only with "Unknown language". Keep the formatting, names, and code unchanged. Return only the translation.`,
	summarize: () =>
		"Summarize the user's text in a few sentences for a busy reader. Return only the summary.",
} as const;

const MAX_TEXT_CHARS = 20_000;
const MAX_LANGUAGE_CHARS = 40;
// Letters, spaces, hyphens, apostrophes, and parentheses, as in "Brazilian Portuguese" or "Chinese (Traditional)".
const LANGUAGE_PATTERN = /^[\p{L}][\p{L} ()'-]*$/u;
const MAX_BODY_BYTES = 128 * 1024;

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
			`CREATE TABLE IF NOT EXISTS ai_usage (
				user_id text NOT NULL,
				day date NOT NULL DEFAULT current_date,
				requests integer NOT NULL,
				PRIMARY KEY (user_id, day)
			)`,
		)
		.then(() => undefined)
		.catch((error) => {
			schema = undefined;
			throw error;
		});
	return schema;
}

// Counts one request against the caller's daily budget. Returns false once it's used up.
async function useDailyBudget(userId: string): Promise<boolean> {
	await ensureSchema();
	const { rows } = await pool.query<{ requests: number }>(
		`INSERT INTO ai_usage (user_id, day, requests) VALUES ($1, current_date, 1)
		 ON CONFLICT (user_id, day) DO UPDATE SET requests = ai_usage.requests + 1
		 RETURNING requests`,
		[userId],
	);
	return rows[0]!.requests <= DAILY_REQUESTS_PER_USER;
}

function secondsUntilUtcMidnight(): number {
	const now = new Date();
	return Math.ceil((Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1) - now.getTime()) / 1000);
}

let client: OpenAI | undefined;
let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

function getClient(): OpenAI | null {
	const apiKey = process.env.NEON_AI_GATEWAY_TOKEN;
	const baseURL = process.env.NEON_AI_GATEWAY_BASE_URL;
	if (!apiKey || !baseURL) return null;

	client ??= new OpenAI({ apiKey, baseURL: `${baseURL}/v1` });
	return client;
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

async function readBody(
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

function parseText(value: unknown): { text: string } | { error: string } {
	if (typeof value !== "string") return { error: "text must be a string" };
	const text = value.trim();
	if (text.length === 0) return { error: "text must not be empty" };
	if (text.length > MAX_TEXT_CHARS) {
		return { error: `text must be at most ${MAX_TEXT_CHARS} characters` };
	}
	return { text };
}

// Streams the model's reply as plain text. Once the stream has started the status
// code is fixed, so a failure mid-reply ends the body early and logs the error.
async function streamReply(
	gateway: OpenAI,
	system: string,
	text: string,
): Promise<Response> {
	const completion = await gateway.chat.completions.create({
		model: MODEL,
		stream: true,
		max_completion_tokens: MAX_OUTPUT_TOKENS,
		messages: [
			{ role: "system", content: system },
			{ role: "user", content: text },
		],
	});

	const encoder = new TextEncoder();
	const body = new ReadableStream<Uint8Array>({
		async start(controller) {
			try {
				for await (const chunk of completion) {
					const delta = chunk.choices[0]?.delta?.content;
					if (delta) controller.enqueue(encoder.encode(delta));
				}
			} catch (error) {
				console.error("[improve-text] stream failed:", error);
			} finally {
				controller.close();
			}
		},
		cancel() {
			completion.controller.abort();
		},
	});

	return new Response(body, {
		headers: {
			"content-type": "text/plain; charset=utf-8",
			"cache-control": "no-store",
		},
	});
}

const ROUTES = [
	"POST /rewrite { text, tone? }",
	"POST /proofread { text }",
	"POST /shorten { text }",
	"POST /simplify { text }",
	"POST /translate { text, language }",
	"POST /summarize { text }",
];

export default {
	async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		// Collapse "//" so a base URL copied with its trailing slash still matches.
		const route = url.pathname.replace(/\/{2,}/g, "/").replace(/\/+$/, "") || "/";

		if (route === "/" && request.method === "GET") {
			return Response.json({
				name: "Rewrite, proofread, and translate text with AI",
				model: MODEL,
				tones: TONES,
				routes: ROUTES,
			});
		}

		if (request.method !== "POST") {
			return new Response(null, {
				status: 405,
				headers: { Allow: "GET, POST" },
			});
		}

		const actions = [
			"/rewrite",
			"/proofread",
			"/shorten",
			"/simplify",
			"/translate",
			"/summarize",
		];
		if (!actions.includes(route)) {
			return jsonError("Not found", 404);
		}

		// Every action spends AI Gateway credits, so every action needs a signed-in caller.
		const caller = await verifyCaller(request);
		if (!caller) return unauthorized();

		const body = await readBody(request);
		if (!body) return jsonError("Send a JSON object body with text", 400);

		const parsed = parseText(body.text);
		if ("error" in parsed) return jsonError(parsed.error, 400);
		const { text } = parsed;

		let system: string;
		if (route === "/rewrite") {
			const tone = body.tone ?? "neutral";
			if (!TONES.includes(tone as Tone)) {
				return jsonError(`tone must be one of: ${TONES.join(", ")}`, 400);
			}
			system = PROMPTS.rewrite({ tone: tone as Tone });
		} else if (route === "/translate") {
			const language =
				typeof body.language === "string" ? body.language.trim() : "";
			if (language.length === 0 || language.length > MAX_LANGUAGE_CHARS) {
				return jsonError(
					`language must be 1-${MAX_LANGUAGE_CHARS} characters`,
					400,
				);
			}
			if (!LANGUAGE_PATTERN.test(language)) {
				return jsonError("language must be a language name, such as Spanish or Brazilian Portuguese", 400);
			}
			system = PROMPTS.translate({ language });
		} else if (route === "/proofread") {
			system = PROMPTS.proofread();
		} else if (route === "/shorten") {
			system = PROMPTS.shorten();
		} else if (route === "/simplify") {
			system = PROMPTS.simplify();
		} else {
			system = PROMPTS.summarize();
		}

		try {
			if (!caller.sub || !(await useDailyBudget(caller.sub))) {
				return jsonError(
					`Daily limit of ${DAILY_REQUESTS_PER_USER} requests reached. Try again tomorrow.`,
					429,
					{ "retry-after": String(secondsUntilUtcMidnight()) },
				);
			}
		} catch (error) {
			console.error("[improve-text] usage check failed:", error);
			return jsonError("Usage store unavailable", 503);
		}

		const gateway = getClient();
		if (!gateway) {
			return jsonError(
				"AI Gateway is not enabled. Run `neon config add ai-gateway`, then `neon deploy --env .env.local`.",
				503,
			);
		}

		try {
			return await streamReply(gateway, system, text);
		} catch (error) {
			console.error("[improve-text] request failed:", error);
			return jsonError("AI Gateway request failed", 502);
		}
	},
};
