import { pairing } from "../web/pair.js";
import wasm from "../web/core.wasm";
import {
  encode,
  decode,
  hash,
  verify,
  message,
  kinds,
  roles,
} from "../web/protocol.js";
import { rpc } from "./mcp.js";
const relayOrigin = "https://relay-rooms-1iy.pages.dev";
const core = new WebAssembly.Instance(wasm).exports;
const fail = (status, message) => {
  throw Object.assign(Error(message), { status });
};
const str = (v, max) =>
  typeof v === "string" && v.trim() && v.length <= max
    ? v.trim()
    : fail(400, "Invalid text or length");
const number = (v, max = 4294967295) =>
  Number.isInteger(v) && v >= 0 && v <= max ? v : fail(400, "Invalid number");
const token = () =>
  "rl_" +
  encode(crypto.getRandomValues(new Uint8Array(32)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .slice(0, -1);
const error = (e) =>
  Response.json(
    { error: e.status ? e.message : "Internal error" },
    { status: e.status || 500 },
  );
const json = Response.json.bind(Response);
async function parse(req) {
  if (req.headers.get("content-type")?.split(";")[0] !== "application/json")
    fail(415, "Expected JSON");
  const chunks = [];
  let length = 0;
  if (req.body)
    for await (const chunk of req.body) {
      length += chunk.length;
      if (length > 16384) fail(413, "Request too large");
      chunks.push(chunk);
    }
  try {
    return JSON.parse(await new Blob(chunks).text());
  } catch {
    fail(400, "Invalid JSON");
  }
}

export default {
  async fetch(req, env) {
    const headers = new Headers({
      "Cache-Control": "no-store",
      Vary: "Origin",
      "X-Content-Type-Options": "nosniff",
    });
    let res;
    try {
      const app = env.APP_ORIGIN || relayOrigin;
      const address = new URL(req.url);
      const paired = !env.OWNER_HASH;
      if (paired && !/^[A-Za-z0-9_-]{43}$/.test(env.RELAY_CODE?.trim() || ""))
        fail(
          503,
          "Missing room code. Copy the code from Relay into RELAY_CODE in Cloudflare and deploy again.",
        );
      if (paired && req.method === "GET" && address.pathname === "/") {
        const { proof } = await pairing(env.RELAY_CODE.trim(), address.origin);
        headers.set(
          "Location",
          app + "/#" + new URLSearchParams({ setup: address.origin, proof }),
        );
        headers.set("Referrer-Policy", "no-referrer");
        return new Response(null, { status: 302, headers });
      }
      const origin = req.headers.get("Origin");
      if (origin !== null && origin !== app) fail(403, "Origin denied");
      if (origin) headers.set("Access-Control-Allow-Origin", origin);
      if (req.method === "OPTIONS") {
        headers.set(
          "Access-Control-Allow-Headers",
          "Authorization,Content-Type,If-None-Match,MCP-Protocol-Version",
        );
        headers.set("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
        return new Response(null, { status: 204, headers });
      }
      if (!/^Bearer rl_[\w-]{43}$/.test(req.headers.get("Authorization") || ""))
        fail(401, "Project key required");
      if (req.method === "POST") {
        // Bound payloads before entering the serialized project.
        const body = await parse(req);
        req = new Request(req.url, {
          method: "POST",
          headers: req.headers,
          body: JSON.stringify(body),
        });
      }
      res = await env.ROOM.getByName(env.PROJECT_ID || "room").fetch(req);
    } catch (e) {
      res = error(e);
    }
    if (res.status === 401) headers.set("WWW-Authenticate", "Bearer");
    if (res.status === 405) headers.set("Allow", "POST");
    return new Response(res.body, {
      status: res.status,
      headers: [...res.headers, ...headers],
    });
  },
};

export class Project {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = { ...env };
    this.sql = ctx.storage.sql;
    this.sql
      .exec(`CREATE TABLE IF NOT EXISTS room(id INTEGER PRIMARY KEY,project TEXT,name TEXT,owner TEXT,origin TEXT);
 CREATE TABLE IF NOT EXISTS members(id TEXT PRIMARY KEY, name TEXT, role INTEGER, keyhash TEXT UNIQUE);
 CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY, public TEXT, private TEXT);
 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,member TEXT,request TEXT,kind TEXT,body TEXT,envelope TEXT,UNIQUE(member,request));
 CREATE INDEX IF NOT EXISTS by_kind ON events(kind,seq);`);
  }
  rows(sql, ...args) {
    return this.sql.exec(sql, ...args).toArray();
  }
  async fetch(req) {
    const digest = await hash(req.headers.get("Authorization").slice(7));
    const body = req.method === "POST" ? await req.json() : {};
    return this.ctx.blockConcurrencyWhile(async () => {
      try {
        return await this.route(req, digest, body);
      } catch (e) {
        return error(e);
      }
    });
  }
  async signingIdentity() {
    if (this.env.SIGNING_KEY && this.env.PUBLIC_KEY) return;
    let keys = this.rows("SELECT * FROM identity WHERE id=1")[0];
    if (!keys) {
      if (this.head()) fail(503, "Missing signing identity");
      const pair = await crypto.subtle.generateKey("Ed25519", true, [
        "sign",
        "verify",
      ]);
      keys = {
        public: encode(await crypto.subtle.exportKey("raw", pair.publicKey)),
        private: encode(
          await crypto.subtle.exportKey("pkcs8", pair.privateKey),
        ),
      };
      this.sql.exec(
        "INSERT INTO identity VALUES(1,?,?)",
        keys.public,
        keys.private,
      );
    }
    this.env.SIGNING_KEY = keys.private;
    this.env.PUBLIC_KEY = keys.public;
  }
  async addMember(name, role) {
    const id = crypto.randomUUID(),
      key = token();
    this.sql.exec(
      "INSERT INTO members VALUES (?,?,?,?)",
      id,
      name,
      role,
      await hash(key),
    );
    return json({ id, name, role: roles[role] || "invite", token: key });
  }
  async route(req, digest, body) {
    if (!this.env.OWNER_HASH) {
      const url = new URL(req.url);
      let info = this.rows("SELECT * FROM room WHERE id=1")[0];
      const { token } = await pairing(this.env.RELAY_CODE.trim(), url.origin);
      const ownerHash = await hash(token);

      if (info && info.origin !== url.origin)
        fail(403, "Open the original deployed room address.");
      if (url.pathname === "/setup" && req.method === "POST") {
        if (digest !== ownerHash) fail(401, "Room code does not match");
        if (!info)
          this.sql.exec(
            "INSERT INTO room VALUES(1,?,?,?,?)",
            crypto.randomUUID(),
            str(body?.name, 60),
            str(body?.owner, 60),
            url.origin,
          );
        return json({ ready: true });
      }
      if (!info)
        fail(
          409,
          "Open your Cloudflare deployment in the browser that created this room.",
        );
      this.env.PROJECT_ID = info.project;
      this.env.PROJECT_NAME = info.name;
      this.env.OWNER_NAME = info.owner;
      this.ownerHash = ownerHash;
    }
    const { PROJECT_ID, PROJECT_NAME, OWNER_NAME } = this.env;
    const OWNER_HASH = this.env.OWNER_HASH || this.ownerHash;
    const me =
      digest === OWNER_HASH
        ? { id: "owner", name: OWNER_NAME, role: 3 }
        : this.rows(
            "SELECT id,name,role FROM members WHERE keyhash=?",
            digest,
          )[0];
    const routePath = new URL(req.url).pathname;
    // Invite tokens only grant enrollment, never direct context or MCP access.
    if (me && [4, 5].includes(me.role)) {
      if (req.method === "GET" && routePath === "/invitation")
        return json({
          name: PROJECT_NAME,
          role: roles[me.role - 3],
          id: PROJECT_ID,
        });
      if (req.method === "POST" && routePath === "/join")
        return this.addMember(str(body?.name, 60), me.role - 3);
    }
    if (!me || !core.allowed(me.role, 0))
      fail(401, "Invalid or revoked project key");
    await this.signingIdentity();
    const url = new URL(req.url);
    const route = req.method + " " + url.pathname;
    if (url.pathname === "/mcp") {
      if (req.method !== "POST") fail(405, "Use POST");
      if (me.role === 3) fail(403, "Create a separate agent key");
      return rpc(body, {
        write: core.allowed(me.role, 1),
        append: (a) => this.append(me, a),
        read: (a) => this.read(a),
      });
    }
    if (route === "GET /info")
      return json({
        id: PROJECT_ID,
        name: PROJECT_NAME,
        key: this.env.PUBLIC_KEY,
        me: { ...me, role: roles[me.role] },
      });
    if (route === "GET /events") {
      const since = number(Number(url.searchParams.get("since") ?? 0));
      const head = this.head();
      if (since > (head?.seq ?? 0))
        fail(409, "History shortened. Check your deployment.");
      const etag = '"' + (head?.digest ?? "empty") + '"';
      if (
        req.headers.get("If-None-Match") === etag &&
        since === (head?.seq ?? 0)
      )
        return new Response(null, { status: 304, headers: { etag } });
      return json(
        {
          head: head?.seq ?? 0,
          digest: head?.digest ?? "",
          events: this.rows(
            "SELECT envelope FROM events WHERE seq>? ORDER BY seq LIMIT 64",
            since,
          ).map((r) => JSON.parse(r.envelope)),
        },
        { headers: { etag } },
      );
    }
    if (!body || typeof body !== "object" || Array.isArray(body))
      fail(400, "Invalid request");
    if (route === "POST /events") return json(await this.append(me, body));
    if (!core.allowed(me.role, 2)) fail(403, "Owner access required");
    if (route === "GET /members")
      return json(
        this.rows("SELECT id,name,role FROM members WHERE role>0").map((m) => ({
          ...m,
          role: roles[m.role] || "Invite link · " + roles[m.role - 3],
        })),
      );
    if (route === "POST /members" || route === "POST /invites") {
      const role = roles.indexOf(body.role);
      if (![1, 2].includes(role)) fail(400, "Choose reader or writer");
      if (route === "POST /invites")
        return this.addMember("Team link", role + 3);
      return this.addMember(str(body.name, 60), role);
    }
    if (req.method === "DELETE" && url.pathname.startsWith("/members/")) {
      const result = this.sql.exec(
        "UPDATE members SET role=0,keyhash=NULL WHERE id=? AND role>0",
        url.pathname.slice(9),
      );
      if (!result.rowsWritten) fail(404, "Member not found");
      return json({ revoked: true });
    }
    fail(404, "Unknown route");
  }
  head() {
    const row = this.rows(
      "SELECT envelope FROM events ORDER BY seq DESC LIMIT 1",
    )[0];
    return row && JSON.parse(row.envelope);
  }
  read({ query, kind, since, limit = 5 }) {
    const clauses = [],
      args = [];
    if (query !== undefined) {
      clauses.push("instr(lower(body),lower(?))>0");
      args.push(str(query, 120));
    }
    if (kind !== undefined) {
      if (!kinds.includes(kind)) fail(400, "Unknown kind");
      clauses.push("kind=?");
      args.push(kind);
    }
    if (since !== undefined) {
      clauses.push("seq>?");
      args.push(number(since));
    }
    if (!number(limit, 20)) fail(400, "Invalid limit");
    const rows = this.rows(
      "SELECT envelope FROM events " +
        (clauses.length ? "WHERE " + clauses.join(" AND ") : "") +
        " ORDER BY seq " +
        (since === undefined ? "DESC" : "ASC") +
        " LIMIT ?",
      ...args,
      limit,
    );
    return rows.map(({ envelope }) => {
      const { seq, author, time, kind, text } = JSON.parse(envelope);
      return { seq, author, time, kind, text };
    });
  }
  async append(
    me,
    { requestId = crypto.randomUUID(), kind = "decision", text },
  ) {
    if (
      typeof requestId !== "string" ||
      !/^[-\w]{1,80}$/.test(requestId) ||
      !kinds.includes(kind)
    )
      fail(400, "Invalid request ID or kind");
    text = str(text, 2000);
    const old = this.rows(
      "SELECT seq,kind,body FROM events WHERE member=? AND request=?",
      me.id,
      requestId,
    )[0];
    const action = core.append(
      me.role,
      !!old,
      old?.kind === kind && old.body === text,
    );
    if (action === -1) fail(403, "Read-only access");
    if (action === -2) fail(409, "Request ID already used");
    if (action === 0) return { seq: old.seq, duplicate: true };
    const head = this.head();
    const e = {
      project: this.env.PROJECT_ID,
      seq: (head?.seq ?? 0) + 1,
      prev: head?.digest ?? "",
      id: requestId,
      member: me.id,
      author: me.name,
      kind,
      text,
      time: new Date().toISOString(),
    };
    if (e.seq > 4294967295) fail(409, "Sequence exhausted");
    this.signer ??= await crypto.subtle.importKey(
      "pkcs8",
      decode(this.env.SIGNING_KEY),
      "Ed25519",
      false,
      ["sign"],
    );
    this.verifier ??= await crypto.subtle.importKey(
      "raw",
      decode(this.env.PUBLIC_KEY),
      "Ed25519",
      false,
      ["verify"],
    );
    e.signature = encode(
      await crypto.subtle.sign("Ed25519", this.signer, message(e)),
    );
    e.digest = await hash(e.signature);
    await verify(core, this.verifier, e.project, head, e);
    this.sql.exec(
      "INSERT INTO events VALUES(?,?,?,?,?,?)",
      e.seq,
      me.id,
      requestId,
      kind,
      text,
      JSON.stringify(e),
    );
    return { seq: e.seq };
  }
}
