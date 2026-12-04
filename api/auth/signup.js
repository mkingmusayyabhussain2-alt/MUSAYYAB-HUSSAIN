// POST /api/auth/signup — create a portfolio account.
// Storage: own Vercel KV only (no third-party auth). Passwords are
// bcrypt-hashed, never stored in plain text.
var bcrypt = require("bcryptjs");
var crypto = require("crypto");

function kvClient() {
  if (!process.env.KV_REST_API_URL || !process.env.KV_REST_API_TOKEN) return null;
  try { return require("@vercel/kv").kv; } catch (e) { return null; }
}
function send(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  var b = req.body;
  if (typeof b === "string") { try { b = JSON.parse(b); } catch (e) { b = {}; } }
  return (b && typeof b === "object") ? b : {};
}
function newToken() { return crypto.randomBytes(32).toString("hex"); }

module.exports = async function handler(req, res) {
  try {
    if (req.method !== "POST") {
      return send(res, 405, { ok: false, error: "method_not_allowed", message: "POST only." });
    }
    var kv = kvClient();
    if (!kv) {
      return send(res, 503, { ok: false, error: "service_unavailable", message: "Login abhi available nahi hai." });
    }
    var body = readBody(req);
    var username = String(body.username || "").trim();
    var email = String(body.email || "").trim().toLowerCase();
    var password = String(body.password || "");

    if (!/^[A-Za-z0-9_.\-]{3,20}$/.test(username)) {
      return send(res, 400, { ok: false, error: "bad_username", message: "Username 3–20 characters ka ho — sirf letters, numbers, _ . -" });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return send(res, 400, { ok: false, error: "bad_email", message: "Sahi email likho." });
    }
    if (password.length < 6 || password.length > 128) {
      return send(res, 400, { ok: false, error: "bad_password", message: "Password kam se kam 6 characters ka ho." });
    }

    var emailKey = "user:email:" + email;
    var nameKey = "user:name:" + username.toLowerCase();

    var existing = await kv.get(emailKey);
    if (existing) {
      return send(res, 409, { ok: false, error: "email_taken", message: "Is email se account pehle se bana hua hai." });
    }
    var nameTaken = await kv.get(nameKey);
    if (nameTaken) {
      return send(res, 409, { ok: false, error: "username_taken", message: "Ye username pehle se liya hua hai." });
    }

    var hash = await bcrypt.hash(password, 10);
    var user = { username: username, email: email, passwordHash: hash, createdAt: new Date().toISOString() };
    var saved = await kv.set(emailKey, user, { nx: true });
    if (!saved) {
      return send(res, 409, { ok: false, error: "email_taken", message: "Is email se account pehle se bana hua hai." });
    }
    var indexed = await kv.set(nameKey, email, { nx: true });
    if (!indexed) {
      await kv.del(emailKey);
      return send(res, 409, { ok: false, error: "username_taken", message: "Ye username pehle se liya hua hai." });
    }

    var token = newToken();
    await kv.set("session:" + token, { username: username, email: email }, { ex: 604800 });
    return send(res, 200, { ok: true, token: token, user: { username: username, email: email } });
  } catch (e) {
    return send(res, 500, { ok: false, error: "server_error", message: "Kuch ghalat ho gaya. Dobara try karo." });
  }
};
