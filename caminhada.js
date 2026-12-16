const crypto = require('node:crypto');

module.exports = function (app) {
  const sessions = new Map();
  const TTL = 60 * 60 * 1000;
  const validId = id => /^[a-f0-9-]{36}$/.test(String(id));
  const validNumber = value => (typeof value === 'number' || (typeof value === 'string' && value.trim() !== '')) && Number.isFinite(Number(value));
  const validPosition = p => p && validNumber(p.lat) && validNumber(p.lng) && Math.abs(Number(p.lat)) <= 90 && Math.abs(Number(p.lng)) <= 180;
  function ativa(id) {
    const session = sessions.get(id);
    if (!session) return null;
    if (Date.now() >= session.expiraEm) { sessions.delete(id); return null; }
    return session;
  }
  function resposta(session) {
    return { ok: true, id: session.id, lat: session.lat, lng: session.lng, updated_at: session.updatedAt, expires_at: new Date(session.expiraEm).toISOString() };
  }
  app.post('/api/walk', (req, res) => {
    if (!validPosition(req.body)) return res.status(400).json({ ok: false, error: 'Localização inválida.' });
    const session = { id: crypto.randomUUID(), lat: Number(req.body.lat), lng: Number(req.body.lng), updatedAt: new Date().toISOString(), expiraEm: Date.now() + TTL };
    sessions.set(session.id, session);
    res.json(resposta(session));
  });
  app.get('/api/walk/:id', (req, res) => {
    if (!validId(req.params.id)) return res.status(400).json({ ok: false, error: 'Código inválido.' });
    const session = ativa(req.params.id);
    if (!session) return res.status(404).json({ ok: false, error: 'Caminhada encerrada ou expirada.' });
    res.json(resposta(session));
  });
  app.post('/api/walk/:id/pos', (req, res) => {
    if (!validId(req.params.id) || !validPosition(req.body)) return res.status(400).json({ ok: false, error: 'Localização inválida.' });
    const session = ativa(req.params.id);
    if (!session) return res.status(404).json({ ok: false, error: 'Caminhada encerrada ou expirada.' });
    session.lat = Number(req.body.lat);
    session.lng = Number(req.body.lng);
    session.updatedAt = new Date().toISOString();
    res.json(resposta(session));
  });
  app.delete('/api/walk/:id', (req, res) => {
    if (!validId(req.params.id)) return res.status(400).json({ ok: false, error: 'Código inválido.' });
    sessions.delete(req.params.id);
    res.json({ ok: true });
  });
  const timer = setInterval(() => {
    for (const [id, session] of sessions) if (Date.now() >= session.expiraEm) sessions.delete(id);
  }, 5 * 60 * 1000);
  timer.unref();
};
