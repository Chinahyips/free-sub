// free-sub worker: fetch encrypted subscription from jsDelivr, decrypt with
// AES-256-GCM (env.AES_KEY), serve plaintext YAML only at /s/<env.SUB_TOKEN>.
const ENC_URL = "https://cdn.jsdelivr.net/gh/Chinahyips/free-sub@a4049a908475ad87a75b4272a66ff427d3d75e5d/sub.yaml.enc";

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function decryptSub(encText, keyB64) {
  const pkg = JSON.parse(encText);
  if (pkg.alg !== "AES-256-GCM") throw new Error("unsupported alg");
  const key = await crypto.subtle.importKey(
    "raw", b64ToBytes(keyB64), { name: "AES-GCM" }, false, ["decrypt"]
  );
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(pkg.nonce) },
    key,
    b64ToBytes(pkg.ct)
  );
  return new TextDecoder().decode(plain);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "GET" || url.pathname !== `/s/${env.SUB_TOKEN}`) {
      return new Response("Not Found", { status: 404 });
    }
    const upstream = await fetch(ENC_URL, {
      cf: { cacheTtl: 300, cacheEverything: true },
    });
    if (!upstream.ok) {
      return new Response("upstream error", { status: 502 });
    }
    let yaml;
    try {
      yaml = await decryptSub(await upstream.text(), env.AES_KEY);
    } catch (e) {
      return new Response("decrypt error", { status: 500 });
    }
    return new Response(yaml, {
      headers: {
        "Content-Type": "text/yaml; charset=utf-8",
        "Content-Disposition": 'attachment; filename="sub.yaml"',
        "profile-update-interval": "24",
        "Cache-Control": "no-store",
      },
    });
  },
};
