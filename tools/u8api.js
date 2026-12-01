// U8 设备 API 客户端（浏览器侧，纯前端）
// 认证方式：HTTP Digest (realm Highwmg, uri=/cgi/xml_action.cgi)
// 注意：设备只对「带有效认证的 GET」派发 CGI；未认证的 GET 会退回静态查找并返回 404。

/* ---------------- MD5 ---------------- */
export function md5(str) {
  const utf8 = unescape(encodeURIComponent(str));
  const s = utf8.split("").map(c => c.charCodeAt(0));
  const l = s.length;
  const bitLen = l * 8;
  const words = [];
  for (let i = 0; i < l; i++) words[i >> 2] = (words[i >> 2] || 0) | (s[i] << ((i % 4) * 8));
  words[bitLen >> 5] = (words[bitLen >> 5] || 0) | (0x80 << (bitLen % 32));
  const n = (((bitLen + 64) >>> 9) << 4) + 14;
  words[n] = bitLen;
  for (let i = 0; i < words.length; i++) words[i] = words[i] | 0;
  let a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
  const rl = (x, n) => (x << n) | (x >>> (32 - n));
  const F = (x, y, z) => (x & y) | (~x & z);
  const G = (x, y, z) => (x & z) | (y & ~z);
  const H = (x, y, z) => x ^ y ^ z;
  const I = (x, y, z) => y ^ (x | ~z);
  const add = (x, y) => (x + y) | 0;
  const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
             5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
             4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
             6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  const K = [];
  for (let i = 0; i < 64; i++) K[i] = (Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296)) | 0;
  for (let i = 0; i < words.length; i += 16) {
    const oa = a, ob = b, oc = c, od = d;
    for (let j = 0; j < 64; j++) {
      let f, g;
      if (j < 16) { f = F(b, c, d); g = j; }
      else if (j < 32) { f = G(b, c, d); g = (5 * j + 1) % 16; }
      else if (j < 48) { f = H(b, c, d); g = (3 * j + 5) % 16; }
      else { f = I(b, c, d); g = (7 * j) % 16; }
      const tmp = d;
      d = c;
      c = b;
      b = add(b, rl(add(add(a, f), add(K[j], words[i + g] || 0)), S[j]));
      a = tmp;
    }
    a = add(a, oa); b = add(b, ob); c = add(c, oc); d = add(d, od);
  }
  const hex = v => {
    let out = "";
    for (let i = 0; i < 4; i++) out += ((v >> (i * 8)) & 0xff).toString(16).padStart(2, "0");
    return out;
  };
  return hex(a) + hex(b) + hex(c) + hex(d);
}

/* ---------------- Digest ---------------- */
export const DIGEST_URI = "/cgi/xml_action.cgi";

export function buildAuth({ user, pass, realm, nonce, method, nc, cnonce, uri }) {
  const U = uri || DIGEST_URI;
  const ha1 = md5(`${user}:${realm}:${pass}`);
  const ha2 = md5(`${method}:${U}`);
  const ncStr = nc.toString(16).toUpperCase().padStart(8, "0");
  const response = md5(`${ha1}:${nonce}:${ncStr}:${cnonce}:auth:${ha2}`);
  return `Digest username="${user}", realm="${realm}", nonce="${nonce}", uri="${U}", ` +
         `response="${response}", qop=auth, nc=${ncStr}, cnonce="${cnonce}"`;
}

export function randHex(bytes = 8) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return Array.from(a, b => b.toString(16).padStart(2, "0")).join("");
}

/* ---------------- 设备请求 ---------------- */
const state = { nonce: "", realm: "Highwmg", nc: 1, user: "admin", pass: "admin", loggedIn: false };

export function setCred(user, pass) { state.user = user; state.pass = pass; state.nonce = ""; state.loggedIn = false; }
export function getCred() { return { user: state.user, pass: state.pass }; }

async function challenge() {
  const r = await fetch("/login.cgi", { cache: "no-store" });
  const h = r.headers.get("www-authenticate") || "";
  const realm = (/realm="([^"]+)"/.exec(h) || [])[1] || "Highwmg";
  const nonce = (/nonce="([^"]+)"/.exec(h) || [])[1] || "";
  state.realm = realm; state.nonce = nonce; state.nc = 1;
  return h;
}

// 关键：设备必须在 /login.cgi 上收到一次 uri="/cgi/protected.cgi" 的 digest，
// 才会点亮会话；否则所有 CGI 请求都会退回静态查找（404 或 UNAUTHORIZED）。
async function login() {
  await challenge();
  const hdr = buildAuth({ user: state.user, pass: state.pass, realm: state.realm,
                          nonce: state.nonce, method: "GET", nc: state.nc++, cnonce: randHex(),
                          uri: "/cgi/protected.cgi" });
  await fetch("/login.cgi", { cache: "no-store", headers: { Authorization: hdr } });
  state.loggedIn = true;
}

async function call(method, file, body) {
  if (!state.loggedIn) await login();
  const hdr = buildAuth({
    user: state.user, pass: state.pass, realm: state.realm, nonce: state.nonce,
    method: method === "get" ? "GET" : "POST", nc: state.nc++, cnonce: randHex(),
  });
  const url = `/xml_action.cgi?method=${method}&module=duster&file=${encodeURIComponent(file)}`;
  const opt = { method: method === "get" ? "GET" : "POST", cache: "no-store", headers: { Authorization: hdr } };
  if (method !== "get") { opt.headers["Content-Type"] = "text/xml"; opt.body = body || ""; }
  let r = await fetch(url, opt);
  let text = await r.text();
  if (text.includes("UNAUTHORIZED")) {          // 会话过期 → 重新登录再试一次
    const methodUpper = method === "get" ? "GET" : "POST";
    await login();
    opt.headers.Authorization = buildAuth({ user: state.user, pass: state.pass, realm: state.realm,
      nonce: state.nonce, method: methodUpper, nc: state.nc++, cnonce: randHex() });
    r = await fetch(url, opt);
    text = await r.text();
  }
  return { status: r.status, text };
}

export function getFile(file) { return call("get", file); }
export function setFile(file, xml) { return call("set", file, xml); }
