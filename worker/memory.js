import { core } from "./engine.js";
// Full text lookup is local to the room. No embeddings, API calls or model runs.
export function migrate(sql) {
  sql.exec(`CREATE TABLE IF NOT EXISTS current_topics(topic TEXT PRIMARY KEY,seq INTEGER UNIQUE);
 CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY,parent TEXT);
 CREATE INDEX IF NOT EXISTS agent_parent ON agents(parent);
 CREATE VIRTUAL TABLE IF NOT EXISTS memory_search USING fts5(topic,body,tokenize='unicode61');
 CREATE TABLE IF NOT EXISTS memory_schema(version INTEGER PRIMARY KEY);`);
  if (
    !sql.exec("SELECT 1 FROM memory_schema WHERE version=1").toArray().length
  ) {
    sql.exec(
      "INSERT OR REPLACE INTO memory_search(rowid,topic,body) SELECT seq,'',body FROM events",
    );
    sql.exec("INSERT INTO memory_schema VALUES(1)");
  }
}
export function terms(query) {
  const words =
    query
      .normalize("NFKC")
      .toLowerCase()
      .match(/[\p{L}\p{N}]+/gu) || [];
  const keep = words.filter(
    (w) =>
      ![
        "a",
        "an",
        "and",
        "on",
        "or",
        "for",
        "we",
        "i",
        "in",
        "the",
        "is",
        "do",
        "did",
        "of",
        "to",
        "with",
        "our",
        "how",
        "what",
        "about",
        "are",
      ].includes(w),
  );
  return [...new Set(keep.length ? keep : words)]
    .slice(0, 8)
    .map((w) => '"' + w + '"' + (w.length >= 4 ? "*" : ""))
    .join(" OR ");
}
export function compact(event, full = false) {
  const { seq, author, kind, topic, text } = event;
  return {
    seq,
    kind,
    ...(topic ? { topic } : {}),
    author,
    text: !full && text.length > 200 ? text.slice(0, 199) + "…" : text,
  };
}
export function retrieve(room, { query, kind, since, limit, seq }, literal) {
  const match = query && terms(query);
  const params = [],
    clauses = [];
  const rank = !!match && since === undefined && !literal;
  if (query) {
    if (match && !literal) {
      clauses.push("memory_search MATCH ?");
      params.push(match);
    } else {
      clauses.push("instr(lower(e.body),lower(?))>0");
      params.push(query);
    }
  }
  if (kind) {
    clauses.push("e.kind=?");
    params.push(kind);
  }
  if (seq !== undefined) {
    clauses.push("e.seq=?");
    params.push(seq);
  }
  if (since !== undefined) {
    clauses.push("e.seq>?");
    params.push(since);
  }
  if (seq === undefined && since === undefined) {
    // Retain every revision in the log. Only the active revision is used as context.
    clauses.push(
      "(json_extract(e.envelope,'$.topic') IS NULL OR e.seq IN (SELECT seq FROM current_topics))",
    );
  }
  const order =
    since !== undefined
      ? "e.seq ASC"
      : rank
        ? "bm25(memory_search,?,?),e.seq DESC"
        : "e.seq DESC";
  const from =
    match && !literal
      ? "memory_search JOIN events e ON e.seq=memory_search.rowid"
      : "events e";
  // Reuse the same topic/body weighting as the local prompt matcher.
  if (rank) params.push(core.rank(1, 0), core.rank(0, 1));
  const rows = room.rows(
    "SELECT e.envelope FROM " +
      from +
      (clauses.length ? " WHERE " + clauses.join(" AND ") : "") +
      " ORDER BY " +
      order +
      " LIMIT ?",
    ...params,
    limit,
  );
  return rows.map((r) => compact(JSON.parse(r.envelope), seq !== undefined));
}
export function brief(room, since) {
  const head = room.head()?.seq ?? 0;
  if (since !== undefined) {
    if (since > head)
      throw Object.assign(Error("Cursor ahead of room"), { status: 409 });
    const items = room.read({ since, limit: 3 });
    return { head, next: items.at(-1)?.seq ?? since, items };
  }
  // Bring forward current decisions and blockers even after many progress updates.
  const recent = room.read({ limit: 3 });
  const picks = [
    recent[0],
    room.read({ kind: "blocker", limit: 1 })[0],
    room.read({ kind: "decision", limit: 1 })[0],
    recent[1],
    recent[2],
  ];
  const mask = core.context(...picks.map((e) => e?.seq ?? 0));
  const items = picks.filter((_, i) => mask & (1 << i));
  return { head, next: head, items };
}
