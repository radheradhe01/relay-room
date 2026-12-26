import { bytes, encode } from "./protocol.js";
export const setupCode = () =>
  encode(crypto.getRandomValues(new Uint8Array(32)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .slice(0, -1);

// Only the deploying browser and the new Worker know the setup code.
// Origin binding prevents a forged callback from collecting another room's owner token.
export async function pairing(code, origin) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) throw Error("Invalid room code");
  const key = await crypto.subtle.importKey(
    "raw",
    bytes(code),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sign = async (purpose) =>
    encode(
      await crypto.subtle.sign(
        "HMAC",
        key,
        bytes(JSON.stringify(["relay-v1", purpose, origin])),
      ),
    )
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .slice(0, -1);
  return { proof: await sign("return"), token: "rl_" + (await sign("owner")) };
}
