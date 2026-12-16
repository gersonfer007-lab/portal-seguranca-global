// ============================================================
// Portal Seguranca Global — Server-Side Security Backend
// ============================================================
const fontes = require('./fontes');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const morgan = require('morgan');
const path = require('path');
const zlib = require('zlib');
const { sanitizeInput, detectInjection, sanitizeHTML, logEvent, getLog, isPersonalOrCompanyData } = require('./validation');

const app = express();
const PORT = process.env.PORT || 3000;
app.set('trust proxy', 1);

// ============================================================
// SECURITY HEADERS (Helmet)
// ============================================================
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://unpkg.com", "https://cdnjs.cloudflare.com", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://unpkg.com"],
      fontSrc: ["https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:", "https://*.basemaps.cartocdn.com", "https://tile.openstreetmap.org", "https://*.tile.openstreetmap.org", "https://flagcdn.com", "https://*.arcgisonline.com", "https://*.googleapis.com", "https://*.google.com", "https://flagcdn.com", "https://unpkg.com", "https://images.unsplash.com", "https://commons.wikimedia.org", "https://upload.wikimedia.org", "https://thumb.wikimedia.org", "https://api.qrserver.com"],
      connectSrc: ["'self'", "https://formsubmit.co", "https://viacep.com.br", "https://nominatim.openstreetmap.org", "https://ntfy.sh", "https://api.allorigins.win", "https://api.rss2json.com", "https://pt.wikipedia.org", "https://commons.wikimedia.org", "https://overpass-api.de", "https://overpass.kumi.systems", "https://router.project-osrm.org", "https://routing.openstreetmap.de", "https://marine-api.open-meteo.com", "https://api.open-meteo.com"],
      frameSrc: ["https://www.google.com", "https://maps.google.com", "https://earth.google.com"],
      workerSrc: ["'self'", "blob:"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'", "https://formsubmit.co"]
    }
  },
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: "cross-origin" }
}));

// ============================================================
// RATE LIMITING
// ============================================================
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Muitas requisicoes. Aguarde 1 minuto.', code: 'RATE_LIMIT' },
  handler: function(req, res, next, options) {
    logEvent('RATE_LIMIT_SERVER', req.ip + ' — ' + req.path);
    res.status(429).json(options.message);
  }
});

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Limite de buscas atingido (10/min). Aguarde.', code: 'SEARCH_RATE_LIMIT' },
  handler: function(req, res, next, options) {
    logEvent('SEARCH_RATE_LIMIT', req.ip + ' — ' + JSON.stringify(req.body).substring(0, 100));
    res.status(429).json(options.message);
  }
});

// ============================================================
// MIDDLEWARES GERAIS
// ============================================================
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(morgan('combined'));

// ============================================================
// COMPRESSAO GZIP (zlib nativo — reduz ~75% de HTML/JS/CSS/JSON)
// ============================================================
var GZIP_TYPES = ['text/html', 'text/css', 'text/plain', 'text/javascript', 'application/javascript', 'application/json', 'image/svg+xml'];
var GZIP_MIN = 1024; // so comprime acima de 1 KB

app.use(function(req, res, next) {
  if (req.method !== 'GET') return next();
  var accept = String(req.headers['accept-encoding'] || '');
  if (accept.indexOf('gzip') === -1) return next();

  var origWrite = res.write.bind(res);
  var origEnd = res.end.bind(res);
  var chunks = [];
  var gzipping = false;

  res.write = function(chunk, enc) {
    if (gzipping) return true; // durante gzip, bufferiza via end
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, enc || 'utf8'));
    return true;
  };

  res.end = function(chunk, enc) {
    if (chunk) {
      if (Buffer.isBuffer(chunk)) chunks.push(chunk);
      else if (typeof chunk === 'string') chunks.push(Buffer.from(chunk, enc || 'utf8'));
    }
    var body = Buffer.concat(chunks);
    var ctype = String(res.getHeader('Content-Type') || '').split(';')[0].trim();

    var podeGzip = GZIP_TYPES.indexOf(ctype) !== -1 && body.length >= GZIP_MIN;
    if (podeGzip) {
      zlib.gzip(body, { level: 6 }, function(err, out) {
        if (err || !out || out.length >= body.length) {
          // gzip nao compensou: envia original
          res.setHeader('Content-Length', String(body.length));
          origEnd(body);
          return;
        }
        gzipping = true;
        res.setHeader('Content-Encoding', 'gzip');
        res.setHeader('Content-Length', String(out.length));
        res.removeHeader('ETag');
        origEnd(out);
      });
    } else {
      res.setHeader('Content-Length', String(body.length));
      origEnd(body);
    }
  };

  next();
});

// ============================================================
// STATIC FILES (com cache de navegador)
// ============================================================
var ONE_DAY = 86400;
var ONE_WEEK = 604800;

// ============================================================
// BLOQUEIO DE ARQUIVOS DO SERVIDOR (ANTES do static)
// Nenhum arquivo de codigo, configuracao ou dados internos pode
// ser baixado por visitante. Devolve 404 identico ao de rota
// inexistente, sem revelar que o arquivo existe.
// ============================================================
var JS_PUBLICO_RAIZ = ['app.js', 'sw.js', 'constituicao-data.js', 'constituicao-ui.js', 'inicial.js', 'noticias.js', 'zona-rural.js', 'caminhada-segura.js', 'descadastro.js', 'login.js', 'monitorar.js'];
var JSON_PUBLICO_RAIZ = ['manifest.json'];

app.use(function(req, res, next) {
  var p;
  try { p = decodeURIComponent(req.path); } catch (e) { p = req.path; }
  p = String(p).replace(/\/+/g, '/');

  var negado = false;

  // Arquivos exatos do servidor (inclui o store do paywall com dados de usuarios)
  if (['/server.js', '/paywall.js', '/validation.js', '/package.json',
       '/package-lock.json', '/psg-app-corrigido.zip', '/assinatura-gerson.png',
       '/psg-paywall-dados.json', '/psg-paywall-dados.json.tmp', '/relatorios.js',
       '/psg-relatorios.json', '/psg-relatorios.json.tmp', '/.gitignore'].indexOf(p) !== -1) {
    negado = true;
  }
  // Diretorios internos e dotfiles (.git, .github, .env*)
  if (!negado && (/^\/node_modules(\/|$)/.test(p) || /^\/\.git(\/|$)/.test(p) ||
      /^\/\.github(\/|$)/.test(p) || /(^|\/)\.env/i.test(p))) {
    negado = true;
  }
  // .zip na raiz (pacotes de codigo)
  if (!negado && /^\/[^/]+\.zip$/i.test(p)) { negado = true; }
  // .js na raiz: somente os tres scripts publicos do site
  var mj = p.match(/^\/([^/]+\.js)$/i);
  if (!negado && mj && JS_PUBLICO_RAIZ.indexOf(mj[1]) === -1) { negado = true; }
  // .json na raiz: somente o manifest do PWA
  var mjn = p.match(/^\/([^/]+\.json)$/i);
  if (!negado && mjn && JSON_PUBLICO_RAIZ.indexOf(mjn[1]) === -1) { negado = true; }

  if (negado) {
    logEvent('SERVER_FILE_BLOCKED', req.ip + ' — ' + p);
    return res.status(404).json({ error: 'Rota nao encontrada.', code: 'NOT_FOUND' });
  }
  next();
});

app.use(express.static(path.join(__dirname), {
  extensions: ['html'],
  setHeaders: function(res, filePath) {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.set('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(self), payment=(self)');
    // Service Worker: nunca cachear (precisa atualizar sempre)
    if (filePath.endsWith(path.join('sw.js'))) {
      res.set('Cache-Control', 'public, max-age=0, must-revalidate');
      return;
    }
    // HTML: revalida rapido (atualizacoes do portal fluem)
    if (/\.html$/i.test(filePath) || /\.(js|css)$/i.test(filePath)) {
      res.set('Cache-Control', 'public, max-age=0, must-revalidate');
      return;
    }
    // Imagens e manifesto podem ser reutilizados por um dia.
    if (/\.(png|jpg|jpeg|gif|svg|ico|json|woff2?)$/i.test(filePath)) {
      res.set('Cache-Control', 'public, max-age=' + ONE_DAY);
    }
  }
}));

// ============================================================
// RATE LIMIT — SOMENTE NA API (arquivos estaticos nao contam)
// ============================================================
app.use('/api', generalLimiter);

// ============================================================
// API: Validar entrada (Search — Busca por Localizacao)
// ============================================================
app.post('/api/search', searchLimiter, function(req, res) {
  var query = req.body.query;
  if (!query || typeof query !== 'string') {
    logEvent('INVALID_INPUT', req.ip + ' — campo vazio');
    return res.status(400).json({ error: 'Campo de busca obrigatorio.', code: 'EMPTY_INPUT' });
  }

  if (query.length > 200) {
    logEvent('INPUT_TOO_LONG', req.ip + ' — ' + query.length + ' chars');
    return res.status(400).json({ error: 'Entrada muito longa (max 200 caracteres).', code: 'INPUT_TOO_LONG' });
  }

  if (detectInjection(query)) {
    logEvent('INJECTION_BLOCKED', req.ip + ' — ' + query.substring(0, 80));
    return res.status(403).json({ error: 'Entrada bloqueada por politica de seguranca.', code: 'INJECTION_DETECTED' });
  }

  if (isPersonalOrCompanyData(query)) {
    logEvent('PERSONAL_DATA_BLOCKED', req.ip + ' — ' + query.substring(0, 50));
    return res.status(403).json({ error: 'Nao consultamos CPF, CNPJ, RG ou identidade. Use endereco ou CEP.', code: 'PERSONAL_DATA_BLOCKED' });
  }

  var sanitized = sanitizeInput(query);
  if (!sanitized) {
    return res.status(400).json({ error: 'Entrada invalida apos sanitizacao.', code: 'SANITIZED_EMPTY' });
  }

  logEvent('SEARCH_VALIDATED', req.ip + ' — ' + sanitized.substring(0, 50));
  return res.json({ validated: true, query: sanitized });
});

// ============================================================
// API: Health check
// ============================================================
app.get('/api/geo', async (req, res) => {
  try {
    const results = await fontes.buscarEndereco(req.query.q);
    res.json({ ok: true, results: results.map(address => ({ ...address, display_name: address.fullAddress, address })) });
  } catch (e) { res.status(e.status || 503).json({ ok: false, error: e.status ? e.message : 'O serviço de endereços está indisponível. Tente novamente.' }); }
});
app.get('/api/geo/reverse', async (req, res) => {
  try {
    const address = await fontes.reverter(Number(req.query.lat), Number(req.query.lng));
    res.json({ ok: true, address, display_name: address.fullAddress, lat: address.lat, lng: address.lng });
  } catch (e) { res.status(e.status || 503).json({ ok: false, error: e.status ? e.message : 'Não foi possível reconhecer o ponto agora. Tente novamente.' }); }
});
app.get('/api/noticias', async (req, res) => {
  try { res.json(await fontes.lerNoticias(req.query.q, req.query.hl, req.query.gl, req.query.ceid)); }
  catch (e) { res.status(e.status || 503).json({ ok: false, error: 'Não foi possível carregar as notícias. Tente novamente; nenhuma notícia antiga será apresentada como atual.' }); }
});
app.get('/api/rural', async (req, res) => {
  try { res.json(await fontes.rural(Number(req.query.lat), Number(req.query.lng))); }
  catch (e) { res.status(e.status || 503).json({ ok: false, error: e.status ? e.message : 'A consulta rural demorou mais que o esperado. Tente novamente; nenhum dado foi inventado para preencher o resultado.' }); }
});
app.get('/api/rota', async (req, res) => {
  try {
    res.json(await fontes.rota(req.query.origem, req.query.destino,
      req.query.olat === undefined ? NaN : Number(req.query.olat), req.query.olng === undefined ? NaN : Number(req.query.olng)));
  } catch (e) { res.status(e.status || 503).json({ ok: false, error: e.status ? e.message : 'O serviço de rotas está indisponível. Confira os endereços e tente novamente.' }); }
});
require('./caminhada')(app);

app.get('/api/health', function(req, res) {
  res.json({ status: 'ok', uptime: process.uptime(), timestamp: new Date().toISOString() });
});

// ============================================================
// PAYWALL — conta, consulta controlada e assinaturas
// (carregado com try/catch: se algo falhar, o portal segue no ar)
// ============================================================
try {
  require('./paywall')(app);
} catch (paywallErr) {
  console.error('[PAYWALL] modulo nao carregou (portal segue em modo livre):', paywallErr.message);
}

// ============================================================
// REGISTRO DE PROTOCOLOS — verificacao publica /verificar/PSG-...
// ============================================================
try {
  require('./relatorios')(app);
} catch (relErr) {
  console.error('[RELATORIOS] modulo nao carregou (verificacao indisponivel):', relErr.message);
}

// ============================================================
// 404 Handler
// ============================================================
app.use(function(req, res) {
  res.status(404).json({ error: 'Rota nao encontrada.', code: 'NOT_FOUND' });
});

// ============================================================
// Error Handler Global
// ============================================================
app.use(function(err, req, res, next) {
  logEvent('SERVER_ERROR', err.message);
  console.error('[PortalSegurancaGlobal ERROR]', err.message);
  res.status(500).json({ error: 'Erro interno do servidor.', code: 'INTERNAL_ERROR' });
});

// ============================================================
// START + KEEP-ALIVE
// ============================================================
app.listen(PORT, '0.0.0.0', function() {
  console.log('');
  console.log('==============================================');
  console.log('  Portal Seguranca Global v2.0 — 100% Free');
  console.log('==============================================');
  console.log('  Porta:       ' + PORT);
  console.log('  Ambiente:    ' + (process.env.NODE_ENV || 'development'));
  console.log('  Rate Limit:  30 req/min geral, 10/min busca');
  console.log('  Modo:        Busca por Localizacao (Free)');
  console.log('  CSP:         Ativo (sem unsafe-eval)');
  console.log('  Helmet:      Ativo');
  console.log('==============================================');
  console.log('  http://localhost:' + PORT);
  console.log('');

  // Keep-alive: evita que o Render durma por inatividade
  var RENDER_URL = process.env.RENDER_EXTERNAL_URL || process.env.KEEPALIVE_URL;
  if (RENDER_URL) {
    setInterval(function() {
      require('https').get(RENDER_URL + '/api/health', function(res) {
        console.log('[KEEPALIVE] ping status:', res.statusCode);
      }).on('error', function(err) {
        console.error('[KEEPALIVE] erro:', err.message);
      });
    }, 10 * 60 * 1000);
  }
});
