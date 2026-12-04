// POST /api/auth/logout — delete the session token.
function kvClient() {
  if (!process.env.KV_REST_API_URL || !process.env.KV_REST_API_TOKEN) return null;
  try { return require("@vercel/kv").kv; } catch (e) { return null; }
}
function send(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function getToken(req) {
  var h = req.headers && (req.headers.authorization || req.headers.Authorization);
  if (!h) return null;
  var m = /^Bearer\s+(.+)$/.exec(String(h));
  return m ? m[1].trim() : null;
}

module.exports = async function handler(req, res) {
  try {
    if (req.method !== "POST") {
      return send(res, 405, { ok: false, error: "method_not_allowed", message: "POST only." });
    }
    var kv = kvClient();
    if (!kv) {
      return send(res, 503, { ok: false, error: "service_unavailable", message: "Login abhi available nahi hai." });
    }
    var token = getToken(req);
    if (token) await kv.del("session:" + token);
    return send(res, 200, { ok: true });
  } catch (e) {
    return send(res, 500, { ok: false, error: "server_error", message: "Kuch ghalat ho gaya. Dobara try karo." });
  }
};
