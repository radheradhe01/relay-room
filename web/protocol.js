export const bytes = (s) => new TextEncoder().encode(s);
export const encode = (a) =>
  btoa(Array.from(new Uint8Array(a), (v) => String.fromCharCode(v)).join(""));
export const decode = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const hash = async (s) =>
  encode(await crypto.subtle.digest("SHA-256", bytes(s)));
export const message = (e) =>
  bytes(
    JSON.stringify([
      e.project,
      e.seq,
      e.prev,
      e.id,
      e.member,
      e.author,
      e.kind,
      e.text,
      e.time,
      ...(e.topic !== undefined ? [e.topic, e.base] : []),
    ]),
  );
export const kinds = ["decision", "progress", "blocker", "note", "handoff"];
export const roles = ["revoked", "reader", "writer", "owner"];
export async function verify(core, key, project, head, event) {
  const valid = await crypto.subtle.verify(
    "Ed25519",
    key,
    decode(event.signature),
    message(event),
  );
  if (
    !Number.isInteger(event.seq) ||
    event.seq < 1 ||
    event.seq > 0xffffffff ||
    !core.transition(
      head?.seq ?? 0,
      event.seq,
      event.project === project,
      event.prev === (head?.digest ?? ""),
      valid,
    ) ||
    event.digest !== (await hash(event.signature))
  )
    throw Error("Signature or history mismatch. Sync paused.");
}

// Migrated history remains signed by the original room. New entries use the
// destination key. Each range ends at an immutable sequence number.
export function historyVerifier(core, info) {
  const keys = new Map();
  return async (head, event) => {
    const authority =
      info.lineage?.find((range) => event.seq <= range.through) ?? info;
    if (!keys.has(authority.key))
      keys.set(
        authority.key,
        await crypto.subtle.importKey(
          "raw",
          decode(authority.key),
          "Ed25519",
          false,
          ["verify"],
        ),
      );
    await verify(core, keys.get(authority.key), authority.id, head, event);
  };
}
