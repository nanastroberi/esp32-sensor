const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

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
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-api-key, Authorization');

  if (req.method === 'OPTIONS') return res.status(200).end();

  // 1. Simpan data sensor ke database (bisa via tombol Dashboard atau API Key)
  if (req.method === 'POST') {
    const apiKey = req.headers['x-api-key'];
    const authHeader = req.headers.authorization || '';
    const token = authHeader.replace('Bearer ', '');

    const isValidApiKey = Boolean(apiKey && apiKey === process.env.API_SECRET);
    const isValidUser = verifyToken(token, process.env.DASHBOARD_PASSWORD);

    if (!isValidApiKey && !isValidUser) {
      return res.status(401).json({ error: 'Unauthorized: Sesi habis atau API Key tidak valid.' });
    }

    const { temperature, humidity } = req.body || {};
    const temp = parseFloat(temperature);
    const hum = parseFloat(humidity);

    if (isNaN(temp) || isNaN(hum)) {
      return res.status(400).json({ error: 'Nilai suhu atau kelembapan tidak valid.' });
    }

    const { data, error } = await supabase
      .from('sensor_logs')
      .insert([{ temperature: temp, humidity: hum }])
      .select()
      .single();

    if (error) return res.status(500).json({ error: error.message });
    return res.status(201).json({ status: 'recorded', data });
  }

  // 2. Ambil data / Ping DB dari Web Dashboard
  if (req.method === 'GET') {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.replace('Bearer ', '');

    if (!verifyToken(token, process.env.DASHBOARD_PASSWORD)) {
      return res.status(401).json({ error: 'Sesi habis atau belum login.' });
    }

    if (req.query.action === 'ping') {
      if (process.env.DEBUG_MODE !== '1') {
        return res.status(403).json({ error: 'DEBUG_MODE tidak aktif. Set DEBUG_MODE=1 di Vercel.' });
      }

      const startTime = Date.now();
      const { count, error } = await supabase
        .from('sensor_logs')
        .select('*', { count: 'exact', head: true });
      const latencyMs = Date.now() - startTime;

      if (error) {
        return res.status(200).json({
          ok: false,
          latencyMs,
          error: error.message,
          checkedAt: new Date().toISOString()
        });
      }

      return res.status(200).json({
        ok: true,
        latencyMs,
        totalRecords: count ?? 0,
        checkedAt: new Date().toISOString()
      });
    }

    const limit = Math.min(parseInt(req.query.limit) || 50, 1000);
    const { data, error } = await supabase
      .from('sensor_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);

    if (error) return res.status(500).json({ error: error.message });
    return res.status(200).json({ count: data.length, data });
  }

  return res.status(405).json({ error: 'Method not allowed' });
};