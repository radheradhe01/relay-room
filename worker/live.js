export const uri = "relay://room/context";
const encoder = new TextEncoder();
export class Updates {
  clients = new Map();
  issue(member) {
    const id = crypto.randomUUID();
    // An idle client may need to initialize again after Durable Object eviction.
    for (const [key, c] of this.clients)
      if (!c.pipe && c.until < Date.now()) this.clients.delete(key);
    this.clients.set(id, { member, until: Date.now() + 3600000 });
    return id;
  }
  get(id, member) {
    const connection = this.clients.get(id);
    if (!connection || connection.member !== member)
      throw Object.assign(Error("Reinitialize MCP session"), { status: 404 });
    return connection;
  }
  stream(id, member, head, browser = false) {
    const c = this.get(id, member);
    const previous = c.pipe;
    const stream = new ReadableStream({
      start: (controller) => {
        c.pipe = controller;
        c.browser = browser;
        previous?.close();
        controller.enqueue(
          encoder.encode(browser ? "data: " + head + "\n\n" : ": relay\n\n"),
        );
      },
      cancel: () => {
        if (c.pipe === pipe) {
          c.pipe = null;
          if (browser) this.clients.delete(id);
        }
      },
    });
    const pipe = c.pipe;
    if (c.pending) this.send(c, head);
    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-store, no-transform",
      },
    });
  }
  send(c, seq) {
    if (!c.browser && !c.subscribed) return;
    if (!c.pipe) {
      c.pending = true;
      return;
    }
    const msg = c.browser
      ? seq
      : JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/resources/updated",
          params: { uri },
        });
    try {
      if (c.pipe.desiredSize < -8) {
        c.pipe.close();
        c.pipe = null;
        c.pending = true;
        return;
      }
      c.pipe.enqueue(encoder.encode("data: " + msg + "\n\n"));
      c.pending = false;
    } catch {
      c.pipe = null;
      c.pending = true;
    }
  }
  publish(seq) {
    for (const c of this.clients.values()) this.send(c, seq);
  }
  close(id) {
    const c = this.clients.get(id);
    this.clients.delete(id);
    try {
      c?.pipe?.close();
    } catch {}
  }
  revoke(member) {
    for (const [id, c] of this.clients) if (c.member === member) this.close(id);
  }
}
