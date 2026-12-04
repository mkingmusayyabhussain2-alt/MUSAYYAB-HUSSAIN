// GET /api/auth/me — check the session token (Authorization: Bearer <token>)
// and return the logged-in user.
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
    if (req.method !== "GET") {
      return send(res, 405, { ok: false, error: "method_not_allowed", message: "GET only." });
    }
    var kv = kvClient();
    if (!kv) {
      return send(res, 503, { ok: false, error: "service_unavailable", message: "Login abhi available nahi hai." });
    }
    var token = getToken(req);
    if (!token) {
      return send(res, 401, { ok: false, error: "no_session", message: "Login nahi ho." });
    }
    var session = await kv.get("session:" + token);
    if (!session) {
      return send(res, 401, { ok: false, error: "bad_session", message: "Session khatam ho gaya. Dobara login karo." });
    }
    return send(res, 200, { ok: true, user: { username: session.username, email: session.email } });
  } catch (e) {
    return send(res, 500, { ok: false, error: "server_error", message: "Kuch ghalat ho gaya. Dobara try karo." });
  }
};
