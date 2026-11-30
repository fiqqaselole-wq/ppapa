module.exports = async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const SUPABASE_URL = 'https://irpjxnrhmgkpdvmowwhd.supabase.co';
  const SUPABASE_ANON_KEY = 'sb_publishable_GQlEAMh-nZClirnVPQyzJA_5wwugTBL';
  const ENCRYPT_SECRET = 'SHAFIQ_AUTH_SECRET_2026';

  const encryptPayload = (obj) => {
    const bytes = Buffer.from(JSON.stringify(obj), 'utf8');
    const key = Buffer.from(ENCRYPT_SECRET, 'utf8');
    const out = Buffer.alloc(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      out[i] = bytes[i] ^ key[i % key.length];
    }
    return out.toString('base64');
  };

  const headers = {
    apikey: SUPABASE_ANON_KEY,
    Authorization: `Bearer ${SUPABASE_ANON_KEY}`,
    'Content-Type': 'application/json'
  };

  const keyParam = ((req.query?.key || req.body?.key || '') + '').trim().toUpperCase();
  const hwidParam = ((req.query?.hwid || req.body?.hwid || '') + '').trim().toUpperCase();

  try {
    if (keyParam) {
      const r = await fetch(
        `${SUPABASE_URL}/rest/v1/license_keys?key_code=eq.${encodeURIComponent(keyParam)}&limit=1`,
        { headers }
      );
      const rows = await r.json();
      const row = rows?.[0];

      if (!row) {
        return res.status(200).json({ a: false, p: encryptPayload({ err: 'NOT_FOUND', ts: Date.now() }) });
      }

      const st = (row.status || 'UNUSED').toUpperCase();
      if (st === 'BANNED') {
        return res.status(200).json({ a: false, p: encryptPayload({ err: 'BANNED', k: keyParam, ts: Date.now() }) });
      }

      const expMs = row.expires_at ? new Date(row.expires_at).getTime() : null;
      if (!row.is_lifetime && expMs && expMs < Date.now()) {
        return res.status(200).json({ a: false, p: encryptPayload({ err: 'EXPIRED', k: keyParam, ts: Date.now() }) });
      }

      if (hwidParam && (!row.hwid || st === 'UNUSED')) {
        await fetch(`${SUPABASE_URL}/rest/v1/license_keys?id=eq.${row.id}`, {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ status: 'active', hwid: hwidParam })
        });
      } else if (hwidParam && row.hwid && row.hwid !== hwidParam && Number(row.max_devices || 1) === 1) {
        return res.status(200).json({ a: false, p: encryptPayload({ err: 'HWID_MISMATCH', k: keyParam, ts: Date.now() }) });
      }

      return res.status(200).json({
        a: true,
        p: encryptPayload({
          k: row.key_code,
          s: 'ACTIVE',
          lt: Boolean(row.is_lifetime),
          exp: row.expires_at || null,
          hw: row.hwid || hwidParam || null,
          ts: Date.now()
        })
      });
    }

    const r = await fetch(
      `${SUPABASE_URL}/rest/v1/license_keys?select=key_code,status,is_lifetime,expires_at,max_devices,duration_seconds&order=created_at.desc&limit=10`,
      { headers }
    );
    const rows = await r.json();
    return res.status(200).json({
      a: Array.isArray(rows) && rows.length > 0,
      p: encryptPayload({ count: rows?.length || 0, keys: rows || [], ts: Date.now() })
    });
  } catch (e) {
    return res.status(200).json({ a: false, p: encryptPayload({ err: 'SERVER_ERROR', ts: Date.now() }) });
  }
};