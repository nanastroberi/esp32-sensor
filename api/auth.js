const crypto = require('crypto');

function createToken(secret) {
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // Berlaku 24 jam
  const payload = String(expiresAt);
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifyToken(token, secret) {
  if (!token || !secret || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (Date.now() > Number(payload)) return false;
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  if (sig.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();

  const dashPassword = process.env.DASHBOARD_PASSWORD;
  const isDebugMode = process.env.DEBUG_MODE === '1';

  if (!dashPassword) {
    return res.status(500).json({ error: 'DASHBOARD_PASSWORD belum diset di Environment Variables Vercel.' });
  }

  // Cek sesi saat halaman di-refresh
  if (req.method === 'GET') {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.replace('Bearer ', '');
    if (!verifyToken(token, dashPassword)) {
      return res.status(401).json({ authenticated: false });
    }
    return res.status(200).json({ authenticated: true, debugMode: isDebugMode });
  }

  // Proses Login
  if (req.method === 'POST') {
    const { password } = req.body || {};
    if (typeof password !== 'string' || password.length !== dashPassword.length) {
      return res.status(401).json({ error: 'Password salah.' });
    }

    const isMatch = crypto.timingSafeEqual(Buffer.from(password), Buffer.from(dashPassword));
    if (!isMatch) {
      return res.status(401).json({ error: 'Password salah.' });
    }

    const token = createToken(dashPassword);
    return res.status(200).json({ token, debugMode: isDebugMode });
  }

  return res.status(405).json({ error: 'Method not allowed' });
};