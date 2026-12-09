const { createClient } = require('@supabase/supabase-js');

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-api-key');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  // ESP32 mengirim data sensor
  if (req.method === 'POST') {
    const apiKey = req.headers['x-api-key'];
    if (!apiKey || apiKey !== process.env.API_SECRET) {
      return res.status(401).json({ error: 'Unauthorized: Invalid API Key' });
    }

    const { temperature, humidity } = req.body || {};
    const temp = parseFloat(temperature);
    const hum = parseFloat(humidity);

    if (isNaN(temp) || isNaN(hum)) {
      return res.status(400).json({ error: 'Invalid temperature or humidity value' });
    }

    const { data, error } = await supabase
      .from('sensor_logs')
      .insert([{ temperature: temp, humidity: hum }])
      .select()
      .single();

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    return res.status(201).json({ status: 'recorded', data });
  }

  // Dashboard mengambil data monitoring & histori
  if (req.method === 'GET') {
    const limit = Math.min(parseInt(req.query.limit) || 50, 1000);

    const { data, error } = await supabase
      .from('sensor_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(limit);

    if (error) {
      return res.status(500).json({ error: error.message });
    }

    return res.status(200).json({ count: data.length, data });
  }

  return res.status(405).json({ error: 'Method not allowed' });
};