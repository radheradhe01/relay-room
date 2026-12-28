import { historyVerifier, hash, kinds } from "../web/protocol.js";
const bad = (message = "Invalid restore data", status = 400) => {
  throw Object.assign(Error(message), { status });
};
const counter = (n) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
const valid = (s) =>
  typeof s === "string" && s.trim().length > 0 && s.length <= 60;
const uuid = (s) =>
  typeof s === "string" && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/.test(s);
const fingerprint = (s) =>
  typeof s === "string" && /^[A-Za-z0-9+/]{43}=$/.test(s);
export function roster(room) {
  return room.rows(
    `SELECT m.id,m.name,m.role,m.keyhash,a.parent FROM members m LEFT JOIN agents a ON a.id=m.id ORDER BY m.id`,
  );
}
export function transferState(room) {
  const row = room.rows("SELECT manifest,complete FROM transfer WHERE id=1")[0];
  return row && { ...row, config: JSON.parse(row.manifest) };
}
export async function restore(room, core, state, body) {
  const sql = room.sql;
  const counts = () => ({
    events: room.head()?.seq ?? 0,
    members: room.rows("SELECT count(*) AS n FROM members")[0].n,
  });
  if (body?.manifest) {
    const m = body.manifest;
    if (state) {
      if (state.manifest !== JSON.stringify(m))
        bad("Different restore already exists", 409);
      return { ...counts(), complete: !!state.complete };
    }
    if (counts().events || counts().members)
      bad("Only an empty room can be restored", 409);
    if (
      !uuid(m.source) ||
      !counter(m.events) ||
      !counter(m.members) ||
      !fingerprint(m.rosterHash) ||
      !Array.isArray(m.lineage) ||
      !(m.events ? fingerprint(m.digest) : m.digest === "")
    )
      bad();
    let end = 0;
    for (const item of m.lineage) {
      if (
        !uuid(item.id) ||
        !fingerprint(item.key) ||
        !Number.isSafeInteger(item.through) ||
        item.through <= end
      )
        bad();
      end = item.through;
    }
    if (end !== m.events) bad();
    sql.exec("INSERT INTO transfer VALUES(1,?,0)", JSON.stringify(m));
    return counts();
  }
  if (!state || state.complete) bad("Restore unavailable", 409);
  const m = state.config;
  const pos = counts();
  if (body?.finish === true) {
    if (
      !core.restore_ready(
        pos.events,
        m.events,
        pos.members,
        m.members,
        m.digest === (room.head()?.digest ?? ""),
        m.rosterHash === (await hash(JSON.stringify(roster(room)))),
      )
    )
      bad("Incomplete restore", 409);
    if (
      room.rows(`SELECT a.id FROM agents a JOIN members child ON child.id=a.id
 LEFT JOIN members parent ON parent.id=a.parent LEFT JOIN agents nested ON nested.id=a.parent
 WHERE a.parent!='owner' AND (parent.id IS NULL OR parent.role>2 OR child.role>parent.role OR nested.id IS NOT NULL) LIMIT 1`)
        .length
    )
      bad();
    sql.exec("UPDATE transfer SET complete=1 WHERE id=1");
    return { ...pos, complete: true };
  }
  const { offset, items, kind } = body ?? {};
  if (
    !["events", "members"].includes(kind) ||
    !Array.isArray(items) ||
    !counter(offset) ||
    !core.restore_page(pos[kind], offset, items.length, m[kind])
  )
    bad("Retry from the last saved page", 409);
  if (kind === "members") {
    room.ctx.storage.transactionSync(() => {
      for (const { id, name, role, keyhash, parent } of items) {
        if (
          !uuid(id) ||
          !valid(name) ||
          ![0, 1, 2, 4, 5].includes(role) ||
          !(role ? fingerprint(keyhash) : keyhash === null) ||
          (parent !== null &&
            (role > 2 || (parent !== "owner" && !uuid(parent))))
        )
          bad();
        sql.exec(
          "INSERT INTO members VALUES(?,?,?,?)",
          id,
          name,
          role,
          keyhash,
        );
        if (parent) sql.exec("INSERT INTO agents VALUES(?,?)", id, parent);
      }
    });
  } else {
    let head = room.head();
    const verify = historyVerifier(core, m);
    for (const e of items) {
      if (
        !kinds.includes(e.kind) ||
        !valid(e.author) ||
        !(uuid(e.member) || e.member === "owner") ||
        typeof e.text !== "string" ||
        e.text.length > 2000 ||
        typeof e.id !== "string" ||
        !/^[-\w]{1,80}$/.test(e.id) ||
        !Number.isFinite(Date.parse(e.time)) ||
        (e.topic !== undefined && (!validTopic(e.topic) || !counter(e.base)))
      )
        bad();
      try {
        await verify(head, e);
      } catch {
        bad("Signed history mismatch");
      }
      head = e;
    }
    room.ctx.storage.transactionSync(() => {
      for (const e of items) {
        if (
          e.topic &&
          core.revision(
            room.rows(
              "SELECT seq FROM current_topics WHERE topic=?",
              e.topic,
            )[0]?.seq ?? 0,
            e.base,
            0,
          ) !== 1
        )
          bad("Topic revision mismatch");
        room.insertEvent(e);
      }
    });
  }
  return counts();
}
const validTopic = (s) =>
  typeof s === "string" && /^[\p{L}\p{N}._/ -]{1,64}$/u.test(s);
