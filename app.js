// ============================================================
// CONFIGURACAO DO BACKEND
// Troque pela URL absoluta do backend no Render
// Exemplo: 'https://portal-seguranca-global.onrender.com'
// Deixe vazio ('') para usar chamadas relativas (mesmo dominio)
// ============================================================
const PSG_BACKEND_URL = '';

// ============================================================
// SECURITY MODULE â€” SH_SECURITY (IIFE)
// ============================================================
const SH_SECURITY = (function() {
  'use strict';
  const _log = [];
  const _rateMap = {};
  const RATE_LIMIT = 10;
  const RATE_WINDOW = 60000;
  const THROTTLE_MS = 800;
  let _lastAction = 0;

  function logEvent(type, detail) {
    _log.push({ ts: Date.now(), type, detail, fp: fingerprint() });
    if (_log.length > 500) _log.shift();
  }

  function fingerprint() {
    const d = [navigator.userAgent, navigator.language, screen.width, screen.height, new Date().getTimezoneOffset()];
    let h = 0;
    const s = d.join('|');
    for (let i = 0; i < s.length; i++) { h = ((h << 5) - h) + s.charCodeAt(i); h |= 0; }
    return 'fp_' + Math.abs(h).toString(36);
  }

  function sanitizeHTML(str) {
    if (typeof str !== 'string') return '';
    return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;').replace(/\//g,'&#x2F;');
  }

  function sanitizeInput(str) {
    if (typeof str !== 'string') return '';
    return str.replace(/[<>\"'`;\\(){}[\]]/g, '').trim();
  }

  function detectInjection(str) {
    if (typeof str !== 'string') return false;
    const patterns = [
      /<script/i, /javascript:/i, /on\w+\s*=/i, /eval\s*\(/i,
      /document\.(cookie|write|location)/i, /window\.(location|open)/i,
      /\.\.\//g, /%3C/i, /%3E/i, /union\s+select/i, /drop\s+table/i,
      /insert\s+into/i, /delete\s+from/i, /update\s+.*set/i,
      /src\s*=\s*['"]/i, /href\s*=\s*["']javascript/i
    ];
    for (const p of patterns) { if (p.test(str)) { logEvent('INJECTION_ATTEMPT', str.substring(0, 80)); return true; } }
    return false;
  }

  function checkRateLimit(action) {
    const now = Date.now();
    if (!_rateMap[action]) _rateMap[action] = [];
    _rateMap[action] = _rateMap[action].filter(t => now - t < RATE_WINDOW);
    if (_rateMap[action].length >= RATE_LIMIT) {
      logEvent('RATE_LIMIT', action);
      return false;
    }
    _rateMap[action].push(now);
    return true;
  }

  function throttle() {
    const now = Date.now();
    if (now - _lastAction < THROTTLE_MS) { logEvent('THROTTLE', 'blocked'); return false; }
    _lastAction = now;
    return true;
  }

  function secureStore(key, value) {
    try {
      const data = JSON.stringify(value);
      const encoded = btoa(unescape(encodeURIComponent(data)));
      let hash = 0;
      for (let i = 0; i < data.length; i++) { hash = ((hash << 5) - hash) + data.charCodeAt(i); hash |= 0; }
      sessionStorage.setItem('sh_' + key, JSON.stringify({ d: encoded, h: hash }));
    } catch(e) { logEvent('STORE_ERROR', e.message); }
  }

  function secureRetrieve(key) {
    try {
      const raw = sessionStorage.getItem('sh_' + key);
      if (!raw) return null;
      const obj = JSON.parse(raw);
      const decoded = decodeURIComponent(escape(atob(obj.d)));
      let hash = 0;
      for (let i = 0; i < decoded.length; i++) { hash = ((hash << 5) - hash) + decoded.charCodeAt(i); hash |= 0; }
      if (hash !== obj.h) { logEvent('TAMPER_DETECTED', key); return null; }
      return JSON.parse(decoded);
    }
    catch(e) { return null; }
  }

  function initHoneypot() {
    const forms = document.querySelectorAll('form');
    forms.forEach(function(f) {
      if (f.querySelector('.sh-hp')) return;
      const hp = document.createElement('input');
      hp.type = 'text'; hp.name = 'sh_website_url'; hp.className = 'sh-hp';
      hp.style.cssText = 'position:absolute;left:-9999px;opacity:0;height:0;width:0;';
      hp.tabIndex = -1; hp.autocomplete = 'off';
      f.prepend(hp);
      f.addEventListener('submit', function(e) {
        if (hp.value) { e.preventDefault(); logEvent('HONEYPOT_TRIGGERED', hp.value); }
      });
    });
  }

  function monitorDevTools() {
    setInterval(function() {
      const w = window.outerWidth - window.innerWidth > 160;
      const h = window.outerHeight - window.innerHeight > 160;
      if (w || h) logEvent('DEVTOOLS_OPEN', w ? 'width' : 'height');
    }, 3000);
  }

  function setupCopyProtection() {
    document.addEventListener('contextmenu', function(e) {
      if (e.target.closest('.protected-content')) { e.preventDefault(); logEvent('COPY_ATTEMPT', 'contextmenu'); }
    });
    document.addEventListener('keydown', function(e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 'u' || e.key === 'U')) { e.preventDefault(); logEvent('COPY_ATTEMPT', 'view-source'); }
    });
  }

  function getLog() { return _log.slice(); }

  logEvent('INIT', 'SH_SECURITY loaded');
  try { monitorDevTools(); } catch(e) {}
  try { setupCopyProtection(); } catch(e) {}
  document.addEventListener('DOMContentLoaded', function() {
    try { initHoneypot(); } catch(e) {}
    bindUI();
    logEvent('INIT_COMPLETE', 'All protections active');
  });

  return {
    sanitizeHTML: sanitizeHTML,
    sanitizeInput: sanitizeInput,
    detectInjection: detectInjection,
    checkRateLimit: checkRateLimit,
    throttle: throttle,
    secureStore: secureStore,
    secureRetrieve: secureRetrieve,
    logEvent: logEvent,
    fingerprint: fingerprint,
    getLog: getLog
  };
})();

// ============================================================
// UI BINDINGS
// ============================================================
function bindUI() {
  var searchBtn = document.getElementById('search-btn');
  if (searchBtn) searchBtn.addEventListener('click', handleSearch);

  var searchInput = document.getElementById('search-input');
  if (searchInput) {
    searchInput.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') { e.preventDefault(); handleSearch(); }
    });
  }

  var termsCheckbox = document.getElementById('terms-checkbox');
  var termsBtn = document.getElementById('terms-btn');
  if (termsCheckbox && termsBtn) {
    termsCheckbox.addEventListener('change', function() {
      termsBtn.disabled = !termsCheckbox.checked;
      termsBtn.classList.toggle('disabled', !termsCheckbox.checked);
      termsBtn.classList.toggle('enabled', termsCheckbox.checked);
    });
    termsBtn.addEventListener('click', acceptTerms);
  }

  var btnMapSearch = document.getElementById('btn-map-search');
  if (btnMapSearch) btnMapSearch.addEventListener('click', openMapSearch);

  var btnGpsSearch = document.getElementById('btn-gps-search');
  if (btnGpsSearch) btnGpsSearch.addEventListener('click', searchByGps);

  // Consulta rapida da Constituicao (bloco dourado na home)
  var cqInput = document.getElementById('cq-input');
  var cqBtn = document.getElementById('cq-btn');
  if (cqInput && cqBtn) {
    var cqGo = function() {
      var q = (cqInput.value || '').trim();
      window.location.href = 'constituicao.html' + (q ? '?q=' + encodeURIComponent(q) : '');
    };
    cqBtn.addEventListener('click', cqGo);
    cqInput.addEventListener('keydown', function(e) { if (e.key === 'Enter') cqGo(); });
  }

  var btnPdf = document.getElementById('btn-pdf');
  if (btnPdf) btnPdf.addEventListener('click', generatePDF);

  var btnShare = document.getElementById('btn-share');
  if (btnShare) btnShare.addEventListener('click', openShare);
  ['btn-gps', 'btn-gps-fab', 'nav-gps'].forEach(function(id) {
    var button = document.getElementById(id);
    if (button) button.addEventListener('click', function(event) { event.preventDefault(); window.openGpsModal(); });
  });
  var retry = document.getElementById('search-retry');
  if (retry) retry.addEventListener('click', handleSearch);
  [['gps-close', 'closeGpsModal'], ['gps-calculate', 'gpsCalculate'], ['gps-nav-start', 'gpsStartNav'], ['gps-nav-stop', 'gpsStopNav'], ['gps-sound', 'gpsToggleSound']].forEach(function(item) {
    var button = document.getElementById(item[0]);
    if (button) button.addEventListener('click', function() { window[item[1]](); });
  });
  var gpsOrigin = document.getElementById('gps-origin');
  if (gpsOrigin) gpsOrigin.addEventListener('change', function() { window.gpsSetOrigin(gpsOrigin.value); });
  ['gps-origin-input', 'gps-dest-input'].forEach(function(id) {
    var input = document.getElementById(id);
    if (input) input.addEventListener('keydown', function(event) { if (event.key === 'Enter') window.gpsCalculate(); });
  });

  var btnViewDark = document.getElementById('btn-view-dark');
  if (btnViewDark) btnViewDark.addEventListener('click', function() { switchMapView('dark'); });

  var btnViewSatellite = document.getElementById('btn-view-satellite');
  if (btnViewSatellite) btnViewSatellite.addEventListener('click', function() { switchMapView('satellite'); });

  var btnView3d = document.getElementById('btn-view-3d');
  if (btnView3d) btnView3d.addEventListener('click', function() { switchMapView('3d'); });

  var btnMarkers = document.getElementById('btn-markers');
  if (btnMarkers) btnMarkers.addEventListener('click', toggleMarkers);

  var mapselClose = document.getElementById('mapsel-close');
  if (mapselClose) mapselClose.addEventListener('click', closeMapSearch);

  var mapselCancel = document.getElementById('mapsel-cancel');
  if (mapselCancel) mapselCancel.addEventListener('click', closeMapSearch);

  var mapselConfirm = document.getElementById('mapsel-confirm');
  if (mapselConfirm) mapselConfirm.addEventListener('click', confirmMapSearch);

  var mapselFindBtn = document.getElementById('mapsel-find-btn');
  if (mapselFindBtn) mapselFindBtn.addEventListener('click', mapselFind);

  var mapselGps = document.getElementById('mapsel-gps');
  if (mapselGps) mapselGps.addEventListener('click', function() { runMapselGps(); });

  var mapselFindInput = document.getElementById('mapsel-find');
  if (mapselFindInput) {
    mapselFindInput.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') { e.preventDefault(); mapselFind(); }
    });
  }

  var shareClose = document.getElementById('share-close');
  if (shareClose) shareClose.addEventListener('click', closeShare);

  var shareCancel = document.getElementById('share-cancel');
  if (shareCancel) shareCancel.addEventListener('click', closeShare);

  var shareCopyLink = document.getElementById('share-copy-link');
  if (shareCopyLink) shareCopyLink.addEventListener('click', copyShareLink);

  var shareCopyMsg = document.getElementById('share-copy-msg');
  if (shareCopyMsg) shareCopyMsg.addEventListener('click', copyShareMsg);

  var shareNative = document.getElementById('share-native');
  if (shareNative) shareNative.addEventListener('click', nativeShare);

  document.querySelectorAll('.share-net').forEach(function(btn) {
    btn.addEventListener('click', function() { shareToNetwork(btn.getAttribute('data-share')); });
  });

  var btnLoadGlobe = document.getElementById('btn-load-globe');
  if (btnLoadGlobe) btnLoadGlobe.addEventListener('click', loadGlobeOnDemand);

  // Lazy load do mapa principal quando entrar na viewport
  observeMapLazy();

  // Keep-alive do backend (ping a cada 10 minutos)
  keepBackendAwake();
}

function loadGlobeOnDemand() {
  var globe = document.getElementById('cesium-globe');
  var placeholder = document.getElementById('globe-placeholder');
  var iframe = document.getElementById('earth-iframe');
  if (!globe || !iframe) return;
  globe.classList.add('active');
  if (placeholder) placeholder.style.display = 'none';
  iframe.style.display = 'block';
  if (currentData) { syncEarthWithData(currentData); }
  else { loadEarthView(-23.55, -46.63, 5000); }
}

function observeMapLazy() {
  var mapEl = document.getElementById('map');
  if (!mapEl || typeof L === 'undefined') return;
  if (!('IntersectionObserver' in window)) {
    if (!map) initMap();
    return;
  }
  var observer = new IntersectionObserver(function(entries) {
    entries.forEach(function(entry) {
      if (entry.isIntersecting) {
        if (!map) initMap();
        observer.disconnect();
      }
    });
  }, { rootMargin: '200px' });
  observer.observe(mapEl);
}

function keepBackendAwake() {
  var url = (typeof PSG_BACKEND_URL !== 'undefined' ? PSG_BACKEND_URL : '') + '/api/health';
  function ping() {
    fetch(url).then(function(r) { return r.json(); }).then(function() {
      console.log('[KEEPALIVE] backend acordado');
    }).catch(function(err) {
      console.warn('[KEEPALIVE] backend offline ou dormindo:', err.message);
    });
  }
  ping();
  setInterval(ping, 10 * 60 * 1000);
}

// ============================================================
// STATE
// ============================================================
let map, markersLayer;
let mapselMap = null, mapselMarker = null, mapselChoice = null, mapselReverseSeq = 0;
let markersVisible = false;
let currentData = null;
let chartTypes = null, chartMonthly = null;
let currentMapView = 'dark';
let darkTileLayer = null;
let satelliteTileLayer = null;
let labelsLayer = null;

const TILES = {
  dark: 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',
  satellite: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
  labels: 'https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}'
};

// ============================================================
// INIT MAP
// ============================================================
function initMap() {
  if (map) { map.invalidateSize(); return; }
  map = L.map('map', { center: [-23.55, -46.63], zoom: 13, zoomControl: false, attributionControl: true, scrollWheelZoom: true });
  L.control.zoom({ position: 'topright' }).addTo(map);
  darkTileLayer = L.tileLayer(TILES.dark, { maxZoom: 19, attribution: '&copy; OpenStreetMap' }).addTo(map);
  var status = document.getElementById('map-status');
  darkTileLayer.on('loading', function() { if (status) status.textContent = 'Carregando ruas do OpenStreetMap...'; });
  darkTileLayer.on('load', function() { if (status) status.textContent = 'Mapa: OpenStreetMap. Use os controles para aproximar ou afastar.'; });
  darkTileLayer.on('tileerror', function() { if (status) status.textContent = 'Não foi possível carregar parte das ruas. Verifique a internet e tente novamente.'; });
  markersLayer = L.layerGroup();
  setTimeout(function() { map.invalidateSize(); }, 120);
}


// ============================================================
// GOOGLE EARTH 3D GLOBE (via iframe)
// ============================================================
let earthReady = false;
let currentEarthLat = null;
let currentEarthLng = null;

function loadEarthView(lat, lng, zoom) {
  var iframe = document.getElementById('earth-iframe');
  var loading = document.getElementById('globe-loading');
  loading.classList.remove('hidden');
  var altitude = zoom || 800;
  var url = 'https://www.google.com/maps/embed?pb=!1m14!1m12!1m3!1d' + altitude + '!2d' + lng + '!3d' + lat + '!2m3!1f0!2f0!3f0!3m2!1i1024!2i768!4f13.1!5e1!3m2!1sen!2sbr!4v' + Date.now();
  iframe.onload = function() { loading.classList.add('hidden'); earthReady = true; };
  iframe.src = url;
  currentEarthLat = lat;
  currentEarthLng = lng;
  document.getElementById('globe-coords').textContent = 'Lat ' + lat.toFixed(4) + ' | Lng ' + lng.toFixed(4) + ' | Google Earth 3D';
}

function syncEarthWithData(data) {
  if (!data) return;
  loadEarthView(data.lat, data.lng, 2000);
}

// ============================================================
// MAP VIEW SWITCHER
// ============================================================
function switchMapView(mode) {
  currentMapView = mode;
  document.querySelectorAll('.map-view-toggle button').forEach(function(b) { b.classList.remove('active'); });
  var mapEl = document.getElementById('map');
  var globeEl = document.getElementById('cesium-globe');
  var globeInfo = document.getElementById('globe-info');
  if (mode === 'dark') {
    document.getElementById('btn-view-dark').classList.add('active');
    if (mapEl) mapEl.style.display = 'block';
    if (globeEl) globeEl.style.display = 'none';
    if (globeInfo) globeInfo.classList.remove('active');
    if (map) {
      if (satelliteTileLayer) { map.removeLayer(satelliteTileLayer); satelliteTileLayer = null; }
      if (labelsLayer) { map.removeLayer(labelsLayer); labelsLayer = null; }
      if (!darkTileLayer) { darkTileLayer = L.tileLayer(TILES.dark, { maxZoom: 19 }).addTo(map); }
      else if (!map.hasLayer(darkTileLayer)) { darkTileLayer.addTo(map); }
      map.invalidateSize();
    }
  } else if (mode === 'satellite') {
    document.getElementById('btn-view-satellite').classList.add('active');
    if (mapEl) mapEl.style.display = 'block';
    if (globeEl) globeEl.style.display = 'none';
    if (globeInfo) globeInfo.classList.remove('active');
    if (map) {
      if (darkTileLayer) { map.removeLayer(darkTileLayer); darkTileLayer = null; }
      if (!satelliteTileLayer) {
        satelliteTileLayer = L.tileLayer(TILES.satellite, { maxZoom: 18 }).addTo(map);
        labelsLayer = L.tileLayer(TILES.labels, { maxZoom: 19, pane: 'overlayPane' }).addTo(map);
      } else if (!map.hasLayer(satelliteTileLayer)) { satelliteTileLayer.addTo(map); if (labelsLayer) labelsLayer.addTo(map); }
      map.invalidateSize();
    }
  } else if (mode === '3d') {
    document.getElementById('btn-view-3d').classList.add('active');
    if (mapEl) mapEl.style.display = 'none';
    if (globeEl) globeEl.style.display = 'block';
    if (globeInfo) globeInfo.classList.add('active');
    loadGlobeOnDemand();
  }
}

// ============================================================
// COORDENADAS GPS — reconhece latitude/longitude digitadas
// Formatos aceitos:
//   -23.4205, -51.9331
//   -23.4205 -51.9331
//   lat -23.4205 lon -51.9331
//   -23.4205,-51.9331
// Valida os limites (lat -90..90, lng -180..180).
// ============================================================
function parseCoordinates(texto) {
  if (!texto) return null;
  var t = String(texto).trim();
  // so procede se a string tiver numeros; evita tratar rua "Rua 123" como coord
  var m = t.match(/(-?\d+(?:[.,]\d+)?)[^\d+\-,.]+(-?\d+(?:[.,]\d+)?)/);
  if (!m) return null;
  // exige que nao seja CEP (8 digitos seguidos)
  if (/^\d{8}$/.test(t.replace(/\D/g, ''))) return null;
  var a = parseFloat(m[1].replace(',', '.'));
  var b = parseFloat(m[2].replace(',', '.'));
  if (!isFinite(a) || !isFinite(b)) return null;
  // tenta (lat, lng); se o primeiro estourar o limite de lat, inverte
  if (Math.abs(a) <= 90 && Math.abs(b) <= 180) {
    return { lat: a, lng: b };
  }
  if (Math.abs(b) <= 90 && Math.abs(a) <= 180) {
    return { lat: b, lng: a };
  }
  return null;
}

// ============================================================
// SEARCH (com validacao server-side)
// ============================================================
function psgMostrarErro(message) {
  hideLoading();
  var box = document.getElementById('search-error');
  if (!box) { alert(message); return; }
  box.hidden = false;
  box.querySelector('[data-error-text]').textContent = message;
  box.scrollIntoView({ behavior: 'smooth', block: 'center' });
}
function psgLimparErro() {
  var box = document.getElementById('search-error');
  if (box) box.hidden = true;
}
async function handleSearch() {
  var input = document.getElementById('search-input');
  var raw = (input.value || '').trim();
  psgLimparErro();
  if (!raw) { psgMostrarErro('Digite um endereço, CEP ou escolha um ponto no mapa.'); input.focus(); return; }
  if (!termsAccepted()) { window._pendingSearch = raw; showTermsModal(); return; }
  showLoading('Localizando o endereço...');
  try {
    var parsed = parseCoordinates(raw);
    var geo;
    if (parsed) {
      geo = { lat: parsed.lat, lng: parsed.lng, displayName: parsed.lat + ', ' + parsed.lng, country_code: '' };
    } else {
      geo = await geocodeQuery(raw);
    }
    if (!geo) throw new Error('Endereço não encontrado. Confira o texto ou tente rua, número, cidade e estado.');
    input.value = geo.displayName || raw;
    updateLoading('Consultando fontes públicas...');
    var addressData = {
      street: geo.street || '', neighborhood: geo.neighborhood || '',
      city: geo.city || geo.cityNorm || '', state: geo.state || '',
      country: geo.country || '', country_code: geo.country_code || '',
      cep: geo.cep || geo.postcode || '', fullAddress: geo.fullAddress || geo.displayName || raw,
      lat: geo.lat, lng: geo.lng, fonte: geo.fonte || 'OpenStreetMap/Nominatim'
    };
    var result = await psgConsultar(geo.lat, geo.lng, addressData);
    if (!result.dados || result.dados.semDado) throw new Error((result.dados && result.dados.aviso) || 'A fonte de dados não respondeu. Tente novamente.');
    currentData = result.dados;
    currentData.address = currentData.address || addressData;
    currentData.address.lat = geo.lat;
    currentData.address.lng = geo.lng;
    currentData.address.fonte = geo.fonte || currentData.address.fonte;
    currentData.address.coletadoEm = geo.coletadoEm || currentData.address.coletadoEm;
    currentData.address.precisao = geo.precisao || '';
    renderDashboard(currentData);
    await registrarProtocolo(currentData);
    hideLoading();
  } catch (error) {
    psgMostrarErro(error.message || 'Não foi possível concluir a consulta. Tente novamente.');
  }
}

function openMapSearch() {
  // Respeita o termo de uso, igual a busca por texto
  if (!termsAccepted()) {
    window._pendingMapSearch = true;
    showTermsModal();
    return;
  }
  var ov = document.getElementById('mapsel-overlay');
  if (!ov) return;
  ov.style.display = 'flex';
  setTimeout(function() { ov.classList.add('active'); }, 10);
  setTimeout(initMapSel, 80);
}

function closeMapSearch() {
  var ov = document.getElementById('mapsel-overlay');
  if (!ov) return;
  ov.classList.remove('active');
  setTimeout(function() { ov.style.display = 'none'; }, 260);
}

function initMapSel() {
  if (typeof L === 'undefined') {
    alert('O mapa ainda esta carregando. Aguarde um instante e tente de novo.');
    return;
  }
  if (mapselMap) { mapselMap.invalidateSize(); return; }

  // Comeca com a visao do mundo inteiro (cobertura global)
  mapselMap = L.map('mapsel-map', {
    center: [12, 0], zoom: 2, zoomControl: true,
    attributionControl: false, scrollWheelZoom: true, worldCopyJump: true
  });
  L.tileLayer(TILES.dark, { maxZoom: 19 }).addTo(mapselMap);

  // Se o usuario ja fez uma busca, comeca perto do ultimo local
  if (currentData && currentData.lat != null && currentData.lng != null) {
    mapselMap.setView([currentData.lat, currentData.lng], 13);
  }

  mapselMap.on('click', function(e) {
    mapselPick(e.latlng.lat, e.latlng.lng);
  });

  setTimeout(function() { if (mapselMap) mapselMap.invalidateSize(); }, 120);
}

function mapselPick(lat, lng) {
  if (!mapselMap) return;
  mapselChoice = null;

  var icon = L.divIcon({
    className: '', html: '<div class="mapsel-pin-pulse"></div>',
    iconSize: [18, 18], iconAnchor: [9, 9]
  });
  if (mapselMarker) {
    mapselMarker.setLatLng([lat, lng]);
  } else {
    mapselMarker = L.marker([lat, lng], { icon: icon, draggable: true }).addTo(mapselMap);
    mapselMarker.on('dragend', function(ev) {
      var p = ev.target.getLatLng();
      mapselPick(p.lat, p.lng);
    });
  }

  var hint = document.getElementById('mapsel-hint');
  if (hint) hint.classList.add('gone');

  var box = document.getElementById('mapsel-picked');
  var addrEl = document.getElementById('mapsel-picked-addr');
  var coordEl = document.getElementById('mapsel-picked-coords');
  var btn = document.getElementById('mapsel-confirm');
  if (box) box.classList.add('filled');
  if (coordEl) coordEl.textContent = lat.toFixed(5) + ', ' + lng.toFixed(5);
  if (addrEl) addrEl.textContent = 'Identificando endereco...';
  if (btn) btn.disabled = true;

  mapselReverseGeocode(lat, lng);
}

async function mapselReverseGeocode(lat, lng) {
  var seq = ++mapselReverseSeq;
  try {
    var r = await fetch('/api/geo/reverse?lat=' + encodeURIComponent(lat) + '&lng=' + encodeURIComponent(lng));
    var j = await r.json();
    if (!r.ok || !j.ok) throw new Error(j.error || 'Ponto não reconhecido.');
    if (seq !== mapselReverseSeq) return;
    var a = j.address || {};
    a.country_code = a.countryCode || '';
    a.cep = a.postcode || '';
    a.fullAddress = j.display_name || a.fullAddress;
    mapselChoice = { lat: lat, lng: lng, addressData: a };
    document.getElementById('mapsel-picked-addr').textContent = a.fullAddress;
    document.getElementById('mapsel-confirm').disabled = false;
    document.getElementById('mapsel-map-status').textContent = 'Endereço reconhecido. Confirme para consultar.';
  } catch (error) {
    if (seq !== mapselReverseSeq) return;
    mapselChoice = null;
    document.getElementById('mapsel-picked-addr').textContent = error.message + ' Toque em outro ponto ou tente novamente.';
    document.getElementById('mapsel-confirm').disabled = true;
  }
}

async function mapselFind() {
  var q = document.getElementById('mapsel-find').value.trim();
  if (!q) return;
  initMapSel();
  document.getElementById('mapsel-map-status').textContent = 'Localizando...';
  try {
    var geo = await geocodeQuery(q);
    mapselMap.setView([geo.lat, geo.lng], 13);
    mapselPick(geo.lat, geo.lng);
  } catch (error) { document.getElementById('mapsel-map-status').textContent = error.message; }
}

// GPS dentro do modal
function runMapselGps() {
  if (!navigator.geolocation) { alert('Seu navegador nao permite localizacao por GPS.'); return; }
  var btn = document.getElementById('mapsel-gps');
  if (btn) btn.disabled = true;
  navigator.geolocation.getCurrentPosition(function(pos) {
    if (btn) btn.disabled = false;
    var lat = pos.coords.latitude, lng = pos.coords.longitude;
    if (mapselMap) { mapselMap.setView([lat, lng], 16); mapselPick(lat, lng); }
  }, function(err) {
    if (btn) btn.disabled = false;
    alert(err.code === 1
      ? 'Permissao de localizacao negada. Autorize o acesso no navegador para usar o GPS.'
      : 'Nao foi possivel obter sua localizacao. Escolha o ponto no mapa.');
  }, { enableHighAccuracy: true, timeout: 12000, maximumAge: 60000 });
}

// Botao "Onde estou agora" da tela inicial (sem abrir o modal)
async function searchByGps() {
  psgLimparErro();
  if (!termsAccepted()) { window._pendingGpsSearch = true; showTermsModal(); return; }
  if (!navigator.geolocation) { psgMostrarErro('Seu navegador não oferece localização. Digite o endereço ou escolha um ponto no mapa.'); return; }
  showLoading('Aguardando sua autorização para usar a localização...');
  navigator.geolocation.getCurrentPosition(async function(pos) {
    try { await analyzeCoords(pos.coords.latitude, pos.coords.longitude, null); }
    catch (error) { psgMostrarErro(error.message); }
  }, function() {
    psgMostrarErro('Não foi possível obter a localização. Autorize o acesso no navegador ou digite o endereço manualmente. Nenhuma posição foi armazenada.');
  }, { enableHighAccuracy: false, timeout: 12000, maximumAge: 60000 });
}
function confirmMapSearch() {
  if (!mapselChoice) return;
  var c = mapselChoice;
  closeMapSearch();
  analyzeCoords(c.lat, c.lng, c.addressData).catch(function(error) { psgMostrarErro(error.message); });
}
async function analyzeCoords(lat, lng, addressData) {
  psgLimparErro();
  showLoading('Reconhecendo o ponto escolhido...');
  if (!addressData) {
    var r = await fetch('/api/geo/reverse?lat=' + encodeURIComponent(lat) + '&lng=' + encodeURIComponent(lng));
    var j = await r.json();
    if (!r.ok || !j.ok) throw new Error(j.error || 'Ponto não reconhecido. Tente outro local.');
    addressData = j.address;
    addressData.fullAddress = j.display_name || addressData.fullAddress;
    addressData.cep = addressData.postcode || addressData.cep;
    addressData.country_code = addressData.countryCode || addressData.country_code;
  }
  var input = document.getElementById('search-input');
  if (input) input.value = addressData.fullAddress || '';
  updateLoading('Consultando dados públicos do local...');
  var result = await psgConsultar(lat, lng, addressData);
  if (!result.dados || result.dados.semDado) throw new Error((result.dados && result.dados.aviso) || 'Não foi possível concluir a consulta. Tente novamente.');
  currentData = result.dados;
  currentData.address = currentData.address || addressData;
  currentData.address.lat = lat;
  currentData.address.lng = lng;
  renderDashboard(currentData);
  await registrarProtocolo(currentData);
  hideLoading();
}


// ============================================================
// GEOCODIFICACAO EM CASCATA (global, sem restricao de pais)
// Tenta do mais especifico para o mais generico ate encontrar.
// ============================================================
// --- RODOVIAS E ESTRADAS DO MUNDO INTEIRO ---
// Detecta consultas rodoviarias (BR-116, Rodovia Dutra, Route 66,
// Autobahn A7, Autoestrada A1, Ruta 40, M25, N-340, km 45...) e
// prepara tentativas otimizadas para o Nominatim/OpenStreetMap,
// que cobre estradas de todos os paises do planeta.
var ROAD_WORD_RE = /(rodovia|estrada|trevo|highway|freeway|expressway|motorway|turnpike|parkway|interstate|autobahn|autostrada|autoestrada|autoroute|autopista|carretera|circunvalacion|periferico|ruta|camino|route\b|state road|national road|trunk road|a-road|b-road)/i;
var ROAD_BR_CODE_RE = /\b(br|sp|rj|mg|pr|rs|sc|ba|pe|ce|go|mt|ms|pa|am|ma|pi|rn|al|pb|se|es|to|ro|rr|ap|ac|df)[- ]?\d{2,4}\b/i;
function isRoadQuery(q) {
  if (!q) return false;
  var s = String(q);
  if (ROAD_WORD_RE.test(s)) return true;
  if (ROAD_BR_CODE_RE.test(s)) return true;
  if (/\bkm\.?\s*\d+/i.test(s)) return true;
  if (/\b(i|us|sr|sh|m|a|b|n|ap|ct|eu|d|e|a-?vel)\s?-?\s?\d{1,4}\b/i.test(s) && /\b(route|road|estrada|rodovia|autopista|carretera|autostrada|autobahn|autoroute|autoestrada|highway)\b/i.test(s)) return true;
  return false;
}
// Nomes de paises das edicoes do site (para dar contexto a busca)
var ROAD_COUNTRIES = { br:'Brasil', us:'United States', gb:'United Kingdom', fr:'France', de:'Deutschland', it:'Italia', es:'Espana', pt:'Portugal', ca:'Canada', mx:'Mexico', ar:'Argentina', co:'Colombia', cl:'Chile', pe:'Peru', uy:'Uruguay', py:'Paraguay', ve:'Venezuela', bo:'Bolivia', ec:'Ecuador', cu:'Cuba', do:'Republica Dominicana', jp:'Japan', cn:'China', ru:'Russia', in:'India', au:'Australia', za:'South Africa', nz:'New Zealand', kr:'South Korea', sa:'Saudi Arabia', ae:'United Arab Emirates', tr:'Turkiye', gr:'Greece', nl:'Nederland', be:'Belgique', ch:'Schweiz', at:'Osterreich', se:'Sverige', no:'Norge', dk:'Danmark', fi:'Finland', pl:'Polska', ie:'Ireland', il:'Israel', eg:'Egypt', ma:'Maroc', ng:'Nigeria', ke:'Kenya' };
function roadSelectedCountry() {
  try {
    var cc = (localStorage.getItem('psg_feed_pais') || 'br').toLowerCase();
    return ROAD_COUNTRIES[cc] || '';
  } catch (e) { return ''; }
}
function roadAttempts(q) {
  var raw = String(q);
  // Remove marcadores de km (confundem o geocodificador) mantendo o nome da via
  var base = raw.replace(/\bkm\.?\s*\d+(\s*[-\u2013]\s*\d+)?/gi, '').replace(/\s{2,}/g, ' ').replace(/^[\s,]+|[\s,]+$/g, '');
  var pais = roadSelectedCountry();
  var out = [];
  var push = function(s) { s = String(s).replace(/\s+/g, ' ').trim(); if (s && out.indexOf(s) === -1) out.push(s); };
  if (pais) {
    push(base + ', ' + pais);
    push(raw + ', ' + pais);
  }
  push(base);
  push(raw);
  return out;
}

async function geocodeQuery(q) {
  var response = await fetch('/api/geo?q=' + encodeURIComponent(q));
  var body = await response.json();
  if (!response.ok || !body.ok) throw new Error(body.error || 'O serviço de endereços está indisponível. Tente novamente.');
  var a = body.results[0];
  return {
    lat: a.lat, lng: a.lng, displayName: a.fullAddress, fullAddress: a.fullAddress,
    postcode: a.postcode, cep: a.postcode, street: a.street, neighborhood: a.neighborhood,
    city: a.city, cityNorm: a.cityNorm, state: a.state, country: a.country,
    country_code: a.countryCode, fonte: a.fonte, coletadoEm: a.coletadoEm, precisao: a.precisao
  };
}


// CEP do TRECHO exato: geocodificacao reversa no ponto que a busca
// resolveu. O CEP do centro da rua muda de quadra para quadra e ja saiu
// divergente no relatorio.
var _cepPontoCache = {};

// UF por extenso -> sigla (o Nominatim devolve "Paraná", o ViaCEP quer "PR")
var UF_SIGLAS = {
  'acre':'AC','alagoas':'AL','amapa':'AP','amazonas':'AM','bahia':'BA','ceara':'CE',
  'distrito federal':'DF','espirito santo':'ES','goias':'GO','maranhao':'MA','mato grosso':'MT',
  'mato grosso do sul':'MS','minas gerais':'MG','para':'PA','paraiba':'PB','parana':'PR',
  'pernambuco':'PE','piaui':'PI','rio de janeiro':'RJ','rio grande do norte':'RN',
  'rio grande do sul':'RS','rondonia':'RO','roraima':'RR','santa catarina':'SC','sao paulo':'SP',
  'sergipe':'SE','tocantins':'TO'
};
function _semAcento(t) {
  return String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
}
function _normRua(t) {
  return _semAcento(t)
    .replace(/\b(rua|r|avenida|av|travessa|tv|alameda|al|rodovia|rod|estrada|est)\b\.?/g, ' ')
    .replace(/[0-9]+/g, ' ')
    .replace(/[^a-z ]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

// CEP pelo Correios (ViaCEP) usando a MESMA rua/bairro/cidade do endereco
// resolvido. E a fonte oficial do CEP; o Nominatim as vezes traz um CEP
// antigo para o trecho. Sem resposta, cai no reverso do ponto.
async function cepDoEndereco(dados, lat, lng) {
  var d = dados || {};
  var br = String(d.country_code || '').toLowerCase() === 'br' || /brasil/i.test(String(d.country || ''));
  var rua = String(d.street || '').replace(/\s+\d+\s*$/, '').trim();
  var cidade = String(d.city || '').trim();
  var uf = UF_SIGLAS[_semAcento(d.state).trim()] || String(d.state || '').trim().toUpperCase();
  if (br && rua && cidade && /^[A-Z]{2}$/.test(uf)) {
    try {
      var ctl = new AbortController();
      var tm = setTimeout(function () { ctl.abort(); }, 6000);
      var url = 'https://viacep.com.br/ws/' + encodeURIComponent(uf) + '/' +
        encodeURIComponent(cidade) + '/' + encodeURIComponent(rua) + '/json/';
      var r = await fetch(url, { signal: ctl.signal });
      clearTimeout(tm);
      if (r.ok) {
        var lista = await r.json();
        if (Array.isArray(lista) && lista.length) {
          var alvo = _normRua(rua);
          var iguais = lista.filter(function (x) { return _normRua(x.logradouro) === alvo; });
          var escolha = (iguais.length ? iguais : lista)[0];
          if (escolha && escolha.cep) return String(escolha.cep).trim();
        }
      }
    } catch (e) { /* cai no reverso */ }
  }
  return await cepDoPonto(lat, lng);
}
async function cepDoPonto(lat, lng) {
  var chave = lat.toFixed(5) + ',' + lng.toFixed(5);
  if (Object.prototype.hasOwnProperty.call(_cepPontoCache, chave)) return _cepPontoCache[chave];
  try {
    var ctl = new AbortController();
    var tm = setTimeout(function () { ctl.abort(); }, 6000);
    var r = await fetch('https://nominatim.openstreetmap.org/reverse?format=jsonv2&addressdetails=1&zoom=18&accept-language=pt-BR&lat=' + encodeURIComponent(lat) + '&lon=' + encodeURIComponent(lng), { signal: ctl.signal });
    clearTimeout(tm);
    if (!r.ok) return null;
    var j = await r.json();
    var cep = (j && j.address && j.address.postcode) ? String(j.address.postcode).trim() : '';
    if (cep) { _cepPontoCache[chave] = cep; return cep; }
    return null;
  } catch (e) { return null; }
}

async function geocodeAddress(addressData, rawQuery) {
  // Monta as tentativas do mais especifico para o mais generico.
  // Sempre usando virgula como separador (Nominatim falha com "/" e " - ").
  const A = addressData || {};
  const attempts = [];
  const push = function(parts) {
    const s = parts.filter(Boolean).join(', ').replace(/\s+/g, ' ').trim();
    if (s && attempts.indexOf(s) === -1) attempts.push(s);
  };

  // RODOVIAS: se a consulta parece rodovia/estrada, tenta primeiro as
  // combinacoes otimizadas (nome da via + pais da edicao selecionada)
  const isRoad = isRoadQuery(rawQuery || A.street || '');
  if (isRoad && rawQuery) {
    roadAttempts(rawQuery).forEach(function(s) { if (attempts.indexOf(s) === -1) attempts.push(s); });
    updateLoading('Localizando rodovia no mapa mundial...');
  }

  push([A.street, A.neighborhood, A.city, A.state, A.country]);
  push([A.street, A.city, A.state, A.country]);
  push([A.street, A.city, A.country]);
  push([A.neighborhood, A.city, A.state, A.country]);
  push([A.city, A.state, A.country]);
  push([A.city, A.country]);

  // Consulta crua do usuario, normalizada (troca "/" e " - " por virgula)
  if (rawQuery) {
    const norm = String(rawQuery).replace(/\s*[\/|]\s*/g, ', ').replace(/\s+-\s+/g, ', ').trim();
    push([norm]);
    // Sem o CEP/numero inicial, que costuma atrapalhar
    const noZip = norm.replace(/\b\d{5}-?\d{3}\b/g, '').replace(/^[\s,]+|[\s,]+$/g, '');
    push([noZip]);
  }

  for (let i = 0; i < attempts.length; i++) {
    if (i > 0) { updateLoading('Refinando localizacao...'); await sleep(1100); }
    const hit = await geocodeQuery(attempts[i], isRoad);
    if (hit && isFinite(hit.lat) && isFinite(hit.lng)) return hit;
  }
  return null;
}

// ============================================================
// PAYWALL — a analise agora e calculada no SERVIDOR (/api/consulta).
// O navegador so recebe o que o servidor liberar:
//   assinante/avulsa/cortesia -> resultado completo
//   visitante/bloqueado       -> resumo publico (score aproximado)
// A formula NAO existe mais aqui no cliente de proposito:
// e isso que impede burlar o paywall pelo codigo-fonte.
// ============================================================
function psgToast(msg) {
  var t = document.getElementById('psg-toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'psg-toast';
    t.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e3a8a;color:#fff;padding:12px 22px;border-radius:10px;font-size:.85rem;font-weight:600;z-index:99999;box-shadow:0 8px 30px rgba(0,0,0,.45);border:1px solid rgba(59,130,246,.5);max-width:90vw;text-align:center;display:none;';
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(t._tm);
  t._tm = setTimeout(function () { t.style.display = 'none'; }, 6500);
}

function psgToast(message) {
  var toast = document.createElement('div');
  toast.setAttribute('role', 'status');
  toast.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#16233d;color:white;padding:14px 20px;border-radius:12px;z-index:5000;max-width:90vw;text-align:center;';
  toast.textContent = message;
  document.body.appendChild(toast);
  setTimeout(function() { toast.remove(); }, 5000);
}

async function psgConsultar(lat, lng, addressData) {
  var controller = new AbortController();
  var timer = setTimeout(function() { controller.abort(); }, 45000);
  try {
    var resp = await fetch('/api/consulta', {
      method: 'POST',
      signal: controller.signal,
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ lat: lat, lng: lng, address: addressData })
    });
    var json = await resp.json();
    if (!resp.ok) throw new Error(json.error || 'Não foi possível consultar as fontes públicas. Tente novamente.');
    if (!json.dados || !json.dados.fonte || json.dados.fonte.indisponivel || json.dados.semDado) throw new Error((json.dados && json.dados.aviso) || 'As fontes públicas não retornaram dados suficientes para esta consulta. Tente novamente; não exibiremos zero como se fosse uma medição.');
    return json;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('A consulta demorou mais que o esperado. Tente novamente.');
    throw error;
  } finally { clearTimeout(timer); }
}

function _psgFonteTexto(data) {
  var fonte = data && data.fonte;
  if (!fonte) return 'Fonte não informada';
  return (fonte.nome || 'OpenStreetMap') + (fonte.coletadoEm ? ' | Coleta: ' + fonte.coletadoEm : '');
}
function _psgContagem(data, key) {
  var item = data && data.inventario && data.inventario[key];
  return item && item.n != null ? item.n : 'sem dado';
}

async function registrarProtocolo(data) {
  if (data._protocolo && data._emissaoProtocolo) return { protocolo: data._protocolo, emissao: data._emissaoProtocolo };
  var e = data.address || {}, ind = data.indice || {};
  var response = await fetch('/api/relatorios', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ endereco: e.fullAddress, cidade: e.city || e.cityNorm, estado: e.state, pais: e.country, indice: ind.valor })
  });
  var report = await response.json();
  if (!response.ok || !report.protocolo) throw new Error(report.error || 'Não foi possível registrar o protocolo.');
  data._protocolo = report.protocolo;
  data._emissaoProtocolo = report.emissao;
  var element = document.getElementById('result-protocol');
  if (element) element.textContent = 'Protocolo: ' + report.protocolo + ' · Emissão: ' + new Date(report.emissao).toLocaleString('pt-BR');
  return report;
}

function renderDashboard(data) {
  document.getElementById('main-content').classList.add('active');
  if (!map) { try { initMap(); } catch(e) { console.error('[MAP] initMap falhou:', e); } }
  if (map) map.invalidateSize();
  document.getElementById('result-address').textContent = data.address.fullAddress;
  var metaEl = document.getElementById('result-meta');
  var coordsTxt = data.lat.toFixed(5) + ', ' + data.lng.toFixed(5);
  metaEl.textContent = 'Lat ' + data.lat.toFixed(4) + ' | Lng ' + data.lng.toFixed(4) + (data.address.cep ? ' | CEP ' + data.address.cep : '') + ' | Raio de analise: 1.5km' + (data.address.precisao ? ' | ' + data.address.precisao : '');
  // Botao "Copiar GPS" — facilita o usuario guardar/compartilhar o ponto exato
  if (!document.getElementById('psg-copy-gps')) {
    var btn = document.createElement('button');
    btn.id = 'psg-copy-gps';
    btn.type = 'button';
    btn.style.cssText = 'margin-top:6px;cursor:pointer;background:rgba(59,130,246,.15);color:#93c5fd;border:1px solid rgba(59,130,246,.4);border-radius:8px;padding:5px 14px;font-size:.78rem;font-weight:700;';
    btn.textContent = 'Copiar coordenadas GPS';
    btn.onclick = function () {
      var copiar = data.lat.toFixed(5) + ', ' + data.lng.toFixed(5);
      function ok() { btn.textContent = 'Copiado!'; setTimeout(function () { btn.textContent = 'Copiar coordenadas GPS'; }, 2000); }
      function falhou() {
        var area = document.createElement('textarea');
        area.value = copiar; document.body.appendChild(area); area.select();
        try { document.execCommand('copy'); ok(); } catch (e) { btn.textContent = copiar; }
        document.body.removeChild(area);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(copiar).then(ok).catch(falhou); }
      else { falhou(); }
    };
    metaEl.parentElement.insertBefore(btn, metaEl.nextSibling);
  }
  if (window.WorldClock) WorldClock.setLocalClock(data.address.country_code || '', data.address.state || '');
  if (typeof mostrarPainelAmbiente === 'function') mostrarPainelAmbiente(data.lat, data.lng, data.address);
  if (typeof loadRoadAlerts === 'function') loadRoadAlerts(data.lat, data.lng);
  if (typeof loadNauticAlerts === 'function') loadNauticAlerts(data.lat, data.lng);
  // Mapa: o ponto pesquisado, o raio analisado e as unidades de
  // seguranca mapeadas. Nao ha mais mapa de calor de ocorrencias —
  // essa base nao existe publicamente por endereco.
  try {
    map.setView([data.lat, data.lng], 15);
    setTimeout(function() { try { map.invalidateSize(); } catch(e) {} }, 800);
  } catch(e) {}
  if (markersLayer) {
    markersLayer.clearLayers();
    var pontosReais = [];
    var pts = data.pontos || {};
    (pts.policia || []).forEach(function(p) { pontosReais.push({ lat: p.lat, lng: p.lng, cor: '#3b82f6', tipo: 'Unidade policial', nome: p.nome }); });
    (pts.bombeiros || []).forEach(function(p) { pontosReais.push({ lat: p.lat, lng: p.lng, cor: '#ef4444', tipo: 'Corpo de bombeiros', nome: p.nome }); });
    pontosReais.forEach(function(p) {
      if (p.lat == null || p.lng == null) return;
      markersLayer.addLayer(L.circleMarker([p.lat, p.lng], { radius: 7, color: p.cor, fillColor: p.cor, fillOpacity: .85, weight: 2 }).bindPopup('<b>' + p.tipo + '</b><br>' + p.nome));
    });
    try {
      L.circle([data.lat, data.lng], { radius: (data.raioKm || 1.5) * 1000, color: '#22c55e', fillColor: '#22c55e', fillOpacity: .05, weight: 1.5, dashArray: '6 6' }).addTo(markersLayer);
    } catch (e) {}
    L.marker([data.lat, data.lng]).addTo(markersLayer).bindPopup('<b>Local pesquisado</b><br>' + data.address.fullAddress).openPopup();
    markersVisible = true;
    try { markersLayer.addTo(map); } catch (e) {}
  }
  if (data.teaser) {
    // RESUMO PUBLICO (visitante / sem plano): so o indice aproximado,
    // arredondado para baixo. Nenhum dado pago e renderizado.
    var aprT = (data.indice && data.indice.valor != null) ? data.indice.valor : data.scoreAproximado;
    var corT = aprT == null ? 'var(--text-muted)' : (aprT >= 70 ? 'var(--green)' : aprT >= 40 ? 'var(--yellow)' : 'var(--red)');
    var rotT = aprT == null ? 'SEM DADO' : (aprT >= 70 ? 'AMPLO' : aprT >= 40 ? 'MODERADO' : 'RESTRITO');
    var circT = 2 * Math.PI * 78;
    document.getElementById('score-circle').style.stroke = corT;
    document.getElementById('score-circle').style.strokeDashoffset = circT - ((aprT || 0) / 100) * circT;
    var snT = document.getElementById('score-number');
    snT.textContent = aprT == null ? '--' : '\u2248 ' + aprT;
    snT.style.color = corT;
    document.getElementById('score-label').textContent = rotT + ' \u2014 RESUMO';
    document.getElementById('score-label').style.color = corT;
    document.getElementById('score-timestamp').textContent = data.fonte && data.fonte.coletadoEm ? data.fonte.coletadoEm : '--';
    animatePillar('pillar-servicos', 'pillar-servicos-val', null);
    animatePillar('pillar-mobilidade', 'pillar-mobilidade-val', null);
    animatePillar('pillar-seguranca', 'pillar-seguranca-val', null);
    ['stat-escolas', 'stat-saude', 'stat-policia', 'stat-transporte'].forEach(function(id) {
      var el = document.getElementById(id); if (el) el.textContent = '\u2014';
    });
    var fonteT = document.getElementById('stat-fonte');
    if (fonteT) fonteT.textContent = 'Entre ou crie sua conta gratuita para acessar o inventario com fonte e data.';
    try { if (chartTypes) { chartTypes.destroy(); chartTypes = null; } } catch (e) {}
    psgMostrarSeloPaywall();
    document.getElementById('main-content').scrollIntoView({ behavior: 'smooth' });
    return;
  }
  var ind = data.indice || {};
  var valorInd = ind.valor;
  var fonteTexto = _psgFonteTexto(data);

  // Faixa do indice
  var circunferencia = 2 * Math.PI * 78;
  var cor = valorInd == null ? 'var(--text-muted)' : (valorInd >= 70 ? 'var(--green)' : valorInd >= 40 ? 'var(--yellow)' : 'var(--red)');
  var rotulo = valorInd == null ? 'SEM DADO' : String(ind.faixa || '').toUpperCase() + (ind.parcial ? ' (PARCIAL)' : '');
  document.getElementById('score-circle').style.stroke = cor;
  document.getElementById('score-circle').style.strokeDashoffset = circunferencia - ((valorInd || 0) / 100) * circunferencia;
  var scoreNum = document.getElementById('score-number');
  scoreNum.textContent = valorInd == null ? '--' : valorInd;
  scoreNum.style.color = cor;
  document.getElementById('score-label').textContent = rotulo;
  document.getElementById('score-label').style.color = cor;
  document.getElementById('score-timestamp').textContent = (data.fonte && data.fonte.coletadoEm) ? data.fonte.coletadoEm : '--';

  var dims = ind.dimensoes || {};
  animatePillar('pillar-servicos', 'pillar-servicos-val', dims.servicos);
  animatePillar('pillar-mobilidade', 'pillar-mobilidade-val', dims.mobilidade);
  animatePillar('pillar-seguranca', 'pillar-seguranca-val', dims.seguranca);

  document.getElementById('stat-escolas').textContent = _psgContagem(data, 'escolas');
  document.getElementById('stat-saude').textContent = _psgContagem(data, 'saude');
  document.getElementById('stat-policia').textContent = _psgContagem(data, 'unidadesPoliciais');
  document.getElementById('stat-transporte').textContent = _psgContagem(data, 'pontosOnibus');
  var fonteStat = document.getElementById('stat-fonte');
  if (fonteStat) fonteStat.textContent = fonteTexto;

  // Aviso de cobertura: quando a fonte publica nao tem o dado (ou tem
  // pouco), o usuario precisa saber que o campo esta vazio por isso —
  // nao porque o numero e zero.
  var avisoAntigo = document.getElementById('psg-aviso-dados');
  if (avisoAntigo) avisoAntigo.remove();
  if (data.aviso) {
    var aviso = document.createElement('div');
    aviso.id = 'psg-aviso-dados';
    aviso.style.cssText = 'margin:12px 0;padding:10px 16px;border-radius:11px;font-size:.82rem;line-height:1.5;border:1px solid rgba(245,158,11,.35);background:rgba(245,158,11,.08);color:#fcd34d;';
    aviso.textContent = '\u26a0\ufe0f ' + data.aviso;
    var alvoAviso = document.querySelector('.dashboard-grid');
    if (alvoAviso && alvoAviso.parentElement) alvoAviso.parentElement.insertBefore(aviso, alvoAviso);
  }
  renderCharts(data);
  document.getElementById('main-content').scrollIntoView({ behavior: 'smooth' });
}

function animatePillar(barId, valId, value) {
  var bar = document.getElementById(barId);
  var val = document.getElementById(valId);
  if (!bar || !val) return;
  if (value == null || !isFinite(value)) {
    bar.style.width = '0%';
    val.textContent = 'sem dado';
    val.style.fontSize = '.62rem';
    val.style.opacity = '.7';
    return;
  }
  val.style.fontSize = '';
  val.style.opacity = '';
  bar.style.width = Math.max(0, Math.min(100, value)) + '%';
  val.textContent = value;
}

// ============================================================
// CHARTS
// ============================================================
function renderCharts(data) {
  Chart.defaults.color = '#8b95a8';
  Chart.defaults.borderColor = '#2a3550';
  if (chartTypes) chartTypes.destroy();
  if (chartMonthly) { try { chartMonthly.destroy(); } catch (e) {} chartMonthly = null; }

  var inv = data.inventario || {};
  var ordem = [
    ['escolas', 'Escolas'], ['saude', 'Saude'], ['farmacias', 'Farmacias'],
    ['bancos', 'Bancos'], ['unidadesPoliciais', 'Policia'], ['bombeiros', 'Bombeiros'],
    ['pontosOnibus', 'Onibus'], ['comercios', 'Comercio']
  ];
  var labels = [], valores = [];
  ordem.forEach(function(par) {
    var item = inv[par[0]];
    if (item && item.n != null) { labels.push(par[1]); valores.push(item.n); }
  });
  if (!labels.length) { labels = ['Sem dado']; valores = [0]; }

  chartTypes = new Chart(document.getElementById('chart-types'), {
    type: 'bar',
    data: { labels: labels, datasets: [{ data: valores, backgroundColor: '#3b82f6', borderRadius: 6, borderWidth: 0 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: function(c) { return c.parsed.y + ' no raio de 1,5 km'; } } } },
      scales: { y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,.04)' } }, x: { grid: { display: false } } }
    }
  });
  var fonteEl = document.getElementById('chart-fonte');
  if (fonteEl) fonteEl.textContent = _psgFonteTexto(data);
}

// ============================================================
// MAP CONTROLS
// ============================================================
function toggleMarkers() { markersVisible = !markersVisible; markersVisible ? map.addLayer(markersLayer) : map.removeLayer(markersLayer); }

// ============================================================
// PDF GENERATION
// ============================================================
var _psgPdfLibsPromise = null;
function _psgLoadScript(src) {
  return new Promise(function(resolve, reject) {
    var s = document.createElement('script');
    s.src = src;
    s.async = true;
    s.onload = resolve;
    s.onerror = function() { reject(new Error('Falha ao carregar biblioteca: ' + src)); };
    document.head.appendChild(s);
  });
}
function ensurePdfLibs() {
  if (window.jspdf && window.QRCode) return Promise.resolve();
  if (_psgPdfLibsPromise) return _psgPdfLibsPromise;
  _psgPdfLibsPromise = Promise.all([
    window.jspdf ? Promise.resolve() : _psgLoadScript('/vendor/jspdf.umd.min.js'),
    window.QRCode ? Promise.resolve() : _psgLoadScript('/vendor/qrcode.min.js')
  ]).then(function() {
    if (!window.jspdf || !window.QRCode) throw new Error('Não foi possível preparar o PDF. Tente novamente.');
  }).catch(function(error) { _psgPdfLibsPromise = null; throw error; });
  return _psgPdfLibsPromise;
}


// Bandeiras dos estados brasileiros (Wikimedia Commons / Special:FilePath)
var PSG_BR_STATE_FLAGS = {
  'acre': 'Bandeira do Acre.svg', 'ac': 'Bandeira do Acre.svg',
  'alagoas': 'Bandeira de Alagoas.svg', 'al': 'Bandeira de Alagoas.svg',
  'amapa': 'Bandeira do Amap\u00e1.svg', 'ap': 'Bandeira do Amap\u00e1.svg',
  'amazonas': 'Bandeira do Amazonas.svg', 'am': 'Bandeira do Amazonas.svg',
  'bahia': 'Bandeira da Bahia.svg', 'ba': 'Bandeira da Bahia.svg',
  'ceara': 'Bandeira do Cear\u00e1.svg', 'ce': 'Bandeira do Cear\u00e1.svg',
  'distrito federal': 'Bandeira do Distrito Federal (Brasil).svg', 'df': 'Bandeira do Distrito Federal (Brasil).svg',
  'espirito santo': 'Bandeira do Esp\u00edrito Santo.svg', 'es': 'Bandeira do Esp\u00edrito Santo.svg',
  'goias': 'Bandeira de Goi\u00e1s.svg', 'go': 'Bandeira de Goi\u00e1s.svg',
  'maranhao': 'Bandeira do Maranh\u00e3o.svg', 'ma': 'Bandeira do Maranh\u00e3o.svg',
  'mato grosso': 'Bandeira de Mato Grosso.svg', 'mt': 'Bandeira de Mato Grosso.svg',
  'mato grosso do sul': 'Bandeira de Mato Grosso do Sul.svg', 'ms': 'Bandeira de Mato Grosso do Sul.svg',
  'minas gerais': 'Bandeira de Minas Gerais.svg', 'mg': 'Bandeira de Minas Gerais.svg',
  'para': 'Bandeira do Par\u00e1.svg', 'pa': 'Bandeira do Par\u00e1.svg',
  'paraiba': 'Bandeira da Para\u00edba.svg', 'pb': 'Bandeira da Para\u00edba.svg',
  'parana': 'Bandeira do Paran\u00e1.svg', 'pr': 'Bandeira do Paran\u00e1.svg',
  'pernambuco': 'Bandeira de Pernambuco.svg', 'pe': 'Bandeira de Pernambuco.svg',
  'piaui': 'Bandeira do Piau\u00ed.svg', 'pi': 'Bandeira do Piau\u00ed.svg',
  'rio de janeiro': 'Bandeira do estado do Rio de Janeiro.svg', 'rj': 'Bandeira do estado do Rio de Janeiro.svg',
  'rio grande do norte': 'Bandeira do Rio Grande do Norte.svg', 'rn': 'Bandeira do Rio Grande do Norte.svg',
  'rio grande do sul': 'Bandeira do Rio Grande do Sul.svg', 'rs': 'Bandeira do Rio Grande do Sul.svg',
  'rondonia': 'Bandeira de Rond\u00f4nia.svg', 'ro': 'Bandeira de Rond\u00f4nia.svg',
  'roraima': 'Bandeira de Roraima.svg', 'rr': 'Bandeira de Roraima.svg',
  'santa catarina': 'Bandeira de Santa Catarina.svg', 'sc': 'Bandeira de Santa Catarina.svg',
  'sao paulo': 'Bandeira do estado de S\u00e3o Paulo.svg', 'sp': 'Bandeira do estado de S\u00e3o Paulo.svg',
  'sergipe': 'Bandeira de Sergipe.svg', 'se': 'Bandeira de Sergipe.svg',
  'tocantins': 'Bandeira do Tocantins.svg', 'to': 'Bandeira do Tocantins.svg'
};
var PSG_BR_STATE_NAMES = {
  ac:'Acre',al:'Alagoas',ap:'Amap\u00e1',am:'Amazonas',ba:'Bahia',ce:'Cear\u00e1',df:'Distrito Federal',
  es:'Esp\u00edrito Santo',go:'Goi\u00e1s',ma:'Maranh\u00e3o',mt:'Mato Grosso',ms:'Mato Grosso do Sul',mg:'Minas Gerais',
  pa:'Par\u00e1',pb:'Para\u00edba',pr:'Paran\u00e1',pe:'Pernambuco',pi:'Piau\u00ed',rj:'Rio de Janeiro',rn:'Rio Grande do Norte',
  rs:'Rio Grande do Sul',ro:'Rond\u00f4nia',rr:'Roraima',sc:'Santa Catarina',sp:'S\u00e3o Paulo',se:'Sergipe',to:'Tocantins'
};
function _psgNorm(s) {
  return (s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^\x00-\x7F]/g, '').trim();
}
function _psgUF(stateRaw) {
  var n = _psgNorm(stateRaw);
  if (PSG_BR_STATE_NAMES[n]) return n.toUpperCase();
  for (var k in PSG_BR_STATE_NAMES) { if (_psgNorm(PSG_BR_STATE_NAMES[k]) === n) return k.toUpperCase(); }
  return '';
}
function _psgInitials(s) {
  return ((s || '').normalize('NFC').match(/[\p{L}\p{M}]+/gu) || []).map(function(w) { return Array.from(w)[0]; }).slice(0, 2).join('').toLocaleUpperCase();
}
async function _psgResolveCommonsUrl(fileName) {
  try {
    var api = 'https://pt.wikipedia.org/w/api.php?action=query&titles=File:' + encodeURIComponent(fileName)
      + '&prop=imageinfo&iiprop=url&iiurlwidth=320&format=json&origin=*';
    var r = await fetch(api);
    if (!r.ok) return '';
    var d = await r.json();
    var pages = (d.query && d.query.pages) || {};
    for (var k in pages) {
      var info = pages[k] && pages[k].imageinfo && pages[k].imageinfo[0];
      if (info && info.thumburl) return info.thumburl;
    }
    return '';
  } catch (e) { return ''; }
}
async function _psgSearchCommonsFlag(placeName, context, level) {
  if (!placeName) return '';
  var terms = [
    '"Bandeira de ' + placeName + '"',
    '"Flag of ' + placeName + '"',
    placeName + ' ' + (context || '') + ' bandeira',
    // Termos sem contexto: muitos arquivos no Commons nao seguem o padrao
    // "Bandeira de X" (ex.: "Bandeira Sarandi.jpg") e o contexto com estado
    // funciona como filtro AND que exclui justamente esses arquivos.
    placeName + ' bandeira',
    'bandeira ' + placeName
  ];
  var stop = { 'the': 1, 'of': 1, 'and': 1, 'do': 1, 'da': 1, 'de': 1, 'dos': 1, 'das': 1, 'state': 1, 'province': 1, 'city': 1, 'municipality': 1 };
  var norm = function(s) { return (s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLocaleLowerCase(); };
  var words = function(s) { return norm(s).split(/[^\p{L}\p{N}]+/u).filter(function(w) { return w.length > 2 && !stop[w]; }); };
  var placeTerms = words(placeName);
  if (!placeTerms.length) return '';
  for (var qi = 0; qi < terms.length; qi++) {
    try {
      var api = 'https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrsearch=' + encodeURIComponent(terms[qi])
        + '&gsrnamespace=6&gsrlimit=10&prop=imageinfo&iiprop=url|extmetadata&iiurlwidth=320&format=json&origin=*';
      var ctrl = new AbortController();
      var timer = setTimeout(function(c) { return function() { c.abort(); }; }(ctrl), 5000);
      var r = await fetch(api, { signal: ctrl.signal });
      clearTimeout(timer);
      if (!r.ok) continue;
      var d = await r.json();
      var pages = Object.keys((d.query && d.query.pages) || {}).map(function(k) { return d.query.pages[k]; });
      var candidates = [];
      var contextWords = words(context);
      pages.forEach(function(page) {
        var info = page && page.imageinfo && page.imageinfo[0];
        var title = norm((page && page.title || '').replace(/^File:/i, ''));
        var titleWords = words(title);
        var hasFlagWord = titleWords.some(function(w) { return /^(flag|bandeira|bandera|drapeau|fahne|flagge|pavillon)$/.test(w); });
        if (!info || !info.thumburl || !hasFlagWord || !placeTerms.every(function(w) { return titleWords.indexOf(w) >= 0; })) return;
        if (titleWords.some(function(w) { return /^(proposal|proposed|historical|former|map|vista|photo|cerimonial|proposta|antiga)$/.test(w); })) return;
        if (level === 'state' && titleWords.some(function(w) { return /^(municipal|municipality|municipio|city|cidade|municipio)$/.test(w); })) return;
        var score = 100 - (page.index || 0);
        if (level === 'city' && titleWords.some(function(w) { return /^(municipal|municipality|municipio|city|commune|cidade)$/.test(w); })) score += 20;
        if (level === 'state' && titleWords.some(function(w) { return /^(state|province|region|federal|regional|estado|provincia|departamento)$/.test(w); })) score += 20;
        if (words(context).some(function(w) { return titleWords.indexOf(w) >= 0; })) score += 5;
        // Desempate de cidades homonimas (ex.: Sarandi PR x Sarandi RS):
        // as categorias e a descricao do arquivo no Commons indicam a qual
        // municipio a bandeira pertence; casar com o contexto da consulta.
        var meta = (info.extmetadata || {});
        var metaText = norm([meta.Categories && meta.Categories.value, meta.ImageDescription && meta.ImageDescription.value].join(' '));
        if (contextWords.some(function(w) { return metaText.indexOf(w) >= 0; })) score += 15;
        candidates.push({ score: score, url: info.thumburl });
      });
      candidates.sort(function(a, b) { return b.score - a.score; });
      if (candidates.length) return candidates[0].url;
    } catch (e) { if (typeof timer !== 'undefined') clearTimeout(timer); }
  }
  return '';
}
function _psgWaitImg(img) {
  return new Promise(function(resolve) {
    if (!img || !img.src || img.style.display === 'none') return resolve();
    if (img.complete && img.naturalWidth > 0) return resolve();
    var done = function() { resolve(); };
    img.addEventListener('load', done, { once: true });
    img.addEventListener('error', done, { once: true });
    setTimeout(done, 12000);
  });
}
function _psgSleep(ms) { return new Promise(function(r) { setTimeout(r, ms); }); }
async function _psgReverseLabel(lat, lng) {
  try {
    var r = await fetch('https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=' + lat + '&lon=' + lng + '&zoom=14&accept-language=pt');
    if (!r.ok) return '';
    var d = await r.json();
    var a = d.address || {};
    var bairro = a.suburb || a.neighbourhood || a.quarter || a.village || a.hamlet || '';
    var cidade = a.city || a.town || a.municipality || a.village || '';
    return [bairro, cidade].filter(function(v, i, arr) { return v && arr.indexOf(v) === i; }).join(' \u2014 ');
  } catch (e) { return ''; }
}
function _psgMesAno(d) {
  return d.toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' });
}
function _psgHaversineKm(lat1, lon1, lat2, lon2) {
  var R = 6371;
  var dLat = (lat2 - lat1) * Math.PI / 180, dLon = (lon2 - lon1) * Math.PI / 180;
  var a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}
async function _psgOverpassPolice(lat, lng, raioM) {
  var raio = raioM || 9000;
  var q = '[out:json][timeout:25];(node["amenity"="police"](around:' + raio + ',' + lat + ',' + lng + ');way["amenity"="police"](around:' + raio + ',' + lat + ',' + lng + '););out center tags 40;';
  var endpoints = ['https://overpass.kumi.systems/api/interpreter', 'https://overpass-api.de/api/interpreter'];
  for (var i = 0; i < endpoints.length; i++) {
    var ctl = new AbortController();
    var tm = setTimeout(function () { ctl.abort(); }, 35000);
    try {
      var r = await fetch(endpoints[i], {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'data=' + encodeURIComponent(q),
        signal: ctl.signal
      });
      clearTimeout(tm);
      if (!r.ok) continue;
      var j = await r.json();
      if (j && j.elements && j.elements.length) return j.elements;
    } catch (e) { clearTimeout(tm); }
  }
  return [];
}
// Busca unidades policiais no Nominatim (rapido, cobre o mundo todo,
// traz nome e — quando cadastrado — o telefone via extratags).
// wide=true usa janela de ~25 km (para achar batalhao/delegacia em
// cidade vizinha quando falta unidade na consultada).
async function _psgNominatimPolice(lat, lng, city, stateName, countryName, wide) {
  var tentativas = [];
  var onde = [city, stateName, countryName].filter(Boolean).join(', ');
  if (!wide && onde) tentativas.push({ q: 'police in ' + onde, viewbox: false });
  tentativas.push({ q: 'police', viewbox: true });
  for (var i = 0; i < tentativas.length; i++) {
    try {
      var url = 'https://nominatim.openstreetmap.org/search?format=jsonv2&limit=' + (wide ? 25 : 14) + '&accept-language=pt&extratags=1&q=' + encodeURIComponent(tentativas[i].q);
      if (tentativas[i].viewbox) {
        var d = wide ? 0.23 : 0.06; // janela de ~6 km (ou ~25 km no modo wide)
        url += '&viewbox=' + (lng - d) + ',' + (lat + d) + ',' + (lng + d) + ',' + (lat - d) + '&bounded=1';
      }
      var ctl = new AbortController();
      var timeout = setTimeout(function () { ctl.abort(); }, 6500);
      var r = await fetch(url, { headers: { 'Accept': 'application/json' }, signal: ctl.signal });
      clearTimeout(timeout);
      if (!r.ok) continue;
      var j = await r.json();
      var els = (j || []).filter(function (e) { return e.name && e.lat && e.lon; }).map(function (e) {
        return {
          lat: parseFloat(e.lat), lon: parseFloat(e.lon),
          tags: { name: e.name, phone: (e.extratags && (e.extratags.phone || e.extratags['contact:phone'])) || '' }
        };
      });
      if (els.length) return els;
    } catch (e) {}
  }
  return [];
}
// Preenche a secao 4 do PDF com o batalhao da PM e a delegacia da PC
// mais proximos do ponto central, com telefone (base OpenStreetMap).
async function _psgForcasSeguranca(lat, lng, city, stateName, countryName, countryCode, unidadesPromise) {
  var local = [city, stateName].filter(Boolean).join(' - ') || countryName || '';
  var pmNameEl = document.getElementById('pdf-pm-name');
  var pmCityEl = document.getElementById('pdf-pm-city');
  var pmDetEl = document.getElementById('pdf-pm-detail');
  var pcNameEl = document.getElementById('pdf-pc-name');
  var pcCityEl = document.getElementById('pdf-pc-city');
  var pcDetEl = document.getElementById('pdf-pc-detail');
  var noteEl = document.getElementById('pdf-force-note');
  if (pmCityEl) pmCityEl.textContent = local;
  if (pcCityEl) pcCityEl.textContent = local;

  // Fonte primaria: Nominatim (responde em ~1s)
  var nomBase = await _psgNominatimPolice(lat, lng, city, stateName, countryName);
  // Enriquecimento: Overpass pode acrescentar telefones, sem atrasar a emissao mais que 1,2s.
  var over = [];
  try {
    over = await Promise.race([unidadesPromise, new Promise(function (res) { setTimeout(function () { res([]); }, 1200); })]);
  } catch (e) { over = []; }
  if (!over) over = [];

  function normTxt(s) { return String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, ''); }
  // Soma as duas bases (Nominatim + Overpass), sem duplicar unidade.
  function chaveUnidade(nome) {
    // Compara nome sem acento, pontuacao nem espaco: a mesma unidade aparece
    // como "Miami-Dade County Police Department" no Nominatim e
    // "Miami - Dade County Police Department" no Overpass.
    return normTxt(nome).replace(/[^a-z0-9]+/g, '');
  }
  function mesclar(novas) {
    var vistos = {};
    unidades.forEach(function (u) { var k = chaveUnidade(nomeDe(u)); if (k) vistos[k] = 1; });
    novas.forEach(function (u) {
      var k = chaveUnidade(nomeDe(u));
      if (!k || vistos[k]) return;
      vistos[k] = 1;
      unidades.push(u);
    });
  }
  function distDe(u) {
    var la = (u.lat != null) ? u.lat : (u.center && u.center.lat);
    var lo = (u.lon != null) ? u.lon : (u.center && u.center.lon);
    if (la == null || lo == null) return 999999;
    return _psgHaversineKm(lat, lng, la, lo);
  }
  function telDe(u) {
    if (!u || !u.tags) return '';
    var t = u.tags.phone || u.tags['contact:phone'] || u.tags['contact:mobile'] || '';
    return String(t).split(';')[0].trim();
  }
  function nomeDe(u) { return (u && u.tags && (u.tags.name || u.tags.operator)) || ''; }
  function detalheDe(u) {
    var dKm = (u._d || 0).toFixed(1).replace('.', ',');
    var tel = telDe(u);
    return 'A ' + dKm + ' km do ponto central' + (tel ? ' \u00b7 Tel.: ' + tel : ' \u00b7 telefone nao cadastrado na base colaborativa');
  }

  // Unidades especializadas nao atendem o morador comum no dia a dia
  // (DEMAFE/Delegacia da Mulher, DECCA, DECAT, homicidios, entorpecentes,
  // Policia Federal, Rodoviaria, Bombeiros, institutos de pericia...).
  // Elas ficam de fora da selecao: o relatorio mostra a delegacia e o
  // batalhao comuns mais proximos, que atendem a populacao.
  var RE_ESPECIALIZADA = new RegExp(
    'demafe|\\bdeam\\b|decca|decat|defra|delcen|deprod|deccom|deloc|deab|' +
    'mulher|crianca|adolescent|idoso|deficiente|transito|homicid|' +
    'entorpecent|droga|fraude|estelionato|repressao|meio.?ambiente|' +
    'ambiental|turismo|patrimonio|federal|rodoviaria|migratoria|' +
    'policia tecnica|criminalistica|pericia|instituto|acadepol|academia|' +
    'bombeiro|exercito|marinha|aeronautica|delegacia eletronica|' +
    'delegacia virtual|delegacia do trabalho|tribunal|juizado|' +
    'ministerio publico|delegacia de protecao|' +
    'explosiv|armas e municoes|municoes|gaeco|crime organizado|combate ao crime|' +
    'posto fiscal|alfandega|aduaneir|receita federal|customs|tax office|' +
    'touris|administra|sede administrativa'
  );
  function ehEspecializada(u) {
    return RE_ESPECIALIZADA.test(normTxt(nomeDe(u) + ' ' + ((u.tags && u.tags.operator) || '')));
  }

  function selecionar() {
    // Lista limpa: sem unidades sem nome/coordenada e sem as especializadas,
    // sempre ordenada pela distancia ao ponto central.
    var lista = unidades.map(function (u) { u._d = distDe(u); return u; })
      .filter(function (u) { return u._d < 999998 && nomeDe(u) && !ehEspecializada(u); })
      .sort(function (a, b) { return a._d - b._d; });
    // Fora do Brasil nao existe PM/PC: cartao 1 = unidade policial mais
    // proxima; cartao 2 = delegacia/posto mais proximo (ou a proxima
    // unidade, se nenhuma for identificada como posto policial).
    var brPais = (countryCode || '').toLowerCase() === 'br';
    if (!brPais) {
      var primeira = lista[0] || null;
      var posto = null;
      for (var q = 1; q < lista.length; q++) {
        if (/station|commissariat|comisaria|esquadra|delegacia|department|poste|posto|sheriff|police office/.test(normTxt(nomeDe(lista[q])))) { posto = lista[q]; break; }
      }
      if (!posto && lista.length > 1) posto = lista[1];
      return { pm: primeira, pc: posto, gm: null, generica: primeira };
    }
    // Brasil: escolhe por distancia entre as unidades que servem o morador,
    // com dois desempates — unidade com telefone vence outra ate 0,8 km mais
    // perto e batalhao vence outra unidade da PM ate 1,5 km mais longe.
    // (Antes a escolha era por nome: qualquer "policia civil" ganhava de
    // qualquer "delegacia", e Curitiba mostrava o 9o DP a 7,3 km sem
    // telefone em vez do 1o DP a 5,9 km com telefone.)
    function temTel(u) { return !!telDe(u); }
    function melhorPor(testes, bonusBatalhao) {
      var cand = [];
      for (var i = 0; i < lista.length; i++) {
        var n = normTxt(nomeDe(lista[i]) + ' ' + ((lista[i].tags && lista[i].tags.operator) || ''));
        for (var t = 0; t < testes.length; t++) {
          if (testes[t].test(n)) { cand.push(lista[i]); break; }
        }
      }
      if (!cand.length) return null;
      cand.sort(function (a, b) { return a._d - b._d; });
      var escolhida = cand[0];
      for (var k = 1; k < cand.length; k++) {
        var c = cand[k];
        var vantagemTel = temTel(c) && !temTel(escolhida) && (c._d - escolhida._d) <= 0.8;
        var vantagemBat = bonusBatalhao && /batalhao|\bbpm\b/.test(normTxt(nomeDe(c))) &&
          !/batalhao|\bbpm\b/.test(normTxt(nomeDe(escolhida))) && (c._d - escolhida._d) <= 1.5;
        if (vantagemTel || vantagemBat) { escolhida = c; break; }
      }
      return escolhida;
    }
    var pm = melhorPor([/batalhao|\bbpm\b/, /policia militar/, /rocam|rotam|patrulha|cavalaria/], true);
    var pc = melhorPor([/delegacia|distrito policial/, /policia civil/], false);
    var gm = null;
    for (var g = 0; g < lista.length; g++) {
      if (/guarda\s?-?municipal|\bgcm\b/.test(normTxt(nomeDe(lista[g]) + ' ' + ((lista[g].tags && lista[g].tags.operator) || '')))) { gm = lista[g]; break; }
    }
    return { pm: pm, pc: pc, gm: gm, generica: lista.length ? lista[0] : null };
  }

  // As duas bases somadas desde o inicio: Nominatim acha nomes; Overpass
  // acha telefones e unidades que o Nominatim nao devolve.
  // A lista final nasce vazia e recebe as duas fontes ja sem repeticao —
  // inclusive repeticao dentro do proprio Nominatim.
  var unidades = [];
  mesclar(nomBase || []);
  if (over.length) mesclar(over);
  var sel = selecionar();
  // Faltando batalhao ou delegacia no raio padrao, amplia para ~25 km em
  // duas fontes — Overpass e Nominatim (janela larga) — para cobrir
  // cidades vizinhas, como Sarandi em relacao ao 4o BPM de Maringa.
  if ((!sel.pm || !sel.pc)) {
    try {
      var over25 = await _psgOverpassPolice(lat, lng, 25000);
      if (over25 && over25.length) { mesclar(over25); sel = selecionar(); }
    } catch (e) {}
  }
  if ((!sel.pm || !sel.pc)) {
    try {
      var nomWide = await _psgNominatimPolice(lat, lng, null, null, null, true);
      if (nomWide && nomWide.length) { mesclar(nomWide); sel = selecionar(); }
    } catch (e) {}
  }
  var pm = sel.pm, pc = sel.pc, generica = sel.generica, gm = sel.gm;
  // Sem delegacia identificada: prefere a Guarda Municipal (rotulo proprio GM)
  // e, em ultimo caso, a unidade policial mais proxima.
  if (!pc && gm && gm !== pm) pc = gm;
  if (!pc && generica && generica !== pm) pc = generica;
  // Rotulos por pais: no Brasil PM/PC/GM; fora, POL/DEL/GM (o portal e
  // mundial e "PM"/"PC" nao significam nada em outros paises).
  var brPais = (countryCode || '').toLowerCase() === 'br';
  var pcEhGM = !!(pc && /guarda\s?-?municipal|\bgcm\b/.test(normTxt(nomeDe(pc) + ' ' + (pc.tags.operator || ''))));
  var pmBadgeEl = document.getElementById('pdf-pm-badge');
  var pcBadgeEl = document.getElementById('pdf-pc-badge');
  if (pmBadgeEl) pmBadgeEl.textContent = brPais ? 'PM' : 'POL';
  if (pcBadgeEl) pcBadgeEl.textContent = pcEhGM ? 'GM' : (brPais ? 'PC' : 'DEL');

  // Telefones oficiais das unidades listadas pelos orgaos estaduais (PR).
  // Valem para a unidade em si: quem consulta Sarandi recebe o 4o BPM e o
  // 3o DP, que ficam em Maringa e atendem a regiao — o telefone oficial
  // acompanha a unidade, nao a cidade consultada.
  var cityNorm = normTxt(city), stateNorm = normTxt(stateName);
  if (stateNorm.indexOf('parana') !== -1) {
    if (pm && /4.?batalhao|batalhao.*policia militar/.test(normTxt(nomeDe(pm)))) pm.tags.phone = pm.tags.phone || '(44) 3261-5100';
    if (pc && /3.{0,2}distrito/.test(normTxt(nomeDe(pc)))) pc.tags.phone = pc.tags.phone || '(44) 3267-5224';
  }
  // Completa telefones faltantes com os dados do Overpass. Duas formas de
  // casar a unidade: por proximidade (a menos de 250 m) ou pelo nome — a
  // mesma unidade pode aparecer no Nominatim e no Overpass com coordenadas
  // um pouco diferentes; os tokens com numero (9, 12, 3o...) evitam casar
  // "9o DP" com "3o DP".
  function enriquecerTel(u) {
    if (!u || telDe(u) || !over.length) return;
    var ula = (u.lat != null) ? u.lat : (u.center && u.center.lat);
    var ulo = (u.lon != null) ? u.lon : (u.center && u.center.lon);
    var nomeAlvo = normTxt(nomeDe(u));
    var tokensAlvo = nomeAlvo.split(/[^a-z0-9]+/).filter(function (w) { return w.length > 2 || /\d/.test(w); });
    var melhor = null, melhorD = 0.25, casouNome = false;
    for (var k = 0; k < over.length; k++) {
      var o = over[k];
      if (!o.tags || !(o.tags.phone || o.tags['contact:phone'])) continue;
      var ola = (o.lat != null) ? o.lat : (o.center && o.center.lat);
      var olo = (o.lon != null) ? o.lon : (o.center && o.center.lon);
      var nomeCand = normTxt(nomeDe(o));
      var mesmoNome = tokensAlvo.length >= 2 && tokensAlvo.every(function (w) { return nomeCand.indexOf(w) >= 0; });
      if (mesmoNome) {
        if (!casouNome) { melhor = o; casouNome = true; }
        continue;
      }
      if (!casouNome && ula != null && ulo != null && ola != null && olo != null) {
        var dKm = _psgHaversineKm(ula, ulo, ola, olo);
        if (dKm < melhorD) { melhorD = dKm; melhor = o; }
      }
    }
    if (melhor) u.tags.phone = telDe(melhor);
  }
  if (pm) enriquecerTel(pm);
  if (pc) enriquecerTel(pc);

  var emergBr = (countryCode || '').toLowerCase() === 'br';
  // Nome neutro quando a unidade nao existe: sem isso, o cartao exibia o
  // texto da consulta anterior (ex.: "4o BPM" de Maringa num relatorio de
  // Lisboa).
  var nomePmPadrao = brPais ? 'Policia Militar' : 'Policia';
  var nomePcPadrao = brPais ? 'Policia Civil' : 'Policia';
  if (pmNameEl) pmNameEl.textContent = pm ? nomeDe(pm) : nomePmPadrao;
  if (pmDetEl) pmDetEl.textContent = pm ? detalheDe(pm) : ('Unidade nao localizada na base colaborativa' + (emergBr ? ' \u00b7 Emergencia: 190' : ''));
  if (pcNameEl) pcNameEl.textContent = pc ? nomeDe(pc) : nomePcPadrao;
  if (pcDetEl) pcDetEl.textContent = pc ? detalheDe(pc) : ('Unidade nao localizada na base colaborativa' + (emergBr ? ' \u00b7 Emergencia: 190' : ''));
  if (noteEl) {
    // A nota de telefones conferidos na PMPR/PCPR vale apenas para Maringa;
    // outras cidades mostram somente a nota generica do OpenStreetMap.
    var notaMaringa = (cityNorm.indexOf('maringa') !== -1 && stateNorm.indexOf('parana') !== -1)
      ? ' Telefones das unidades de Maringa conferidos nos sites oficiais da PMPR e PCPR (pmpr.pr.gov.br/4BPM e policiacivil.pr.gov.br/DPI).'
      : '';
    noteEl.textContent = emergBr
      ? 'Emergencias (Brasil): 190 Policia Militar \u00b7 192 SAMU \u00b7 193 Bombeiros \u00b7 180 Violencia contra a mulher \u00b7 181 Disque-Denuncia \u00b7 100 Direitos Humanos. Unidades identificadas por dados publicos do OpenStreetMap.' + notaMaringa + ' Nomes, distancias e telefones podem mudar; confirme antes de se deslocar.'
      : 'Em emergencias, acione o numero de emergencia do seu pais (112 na Europa, 911 nos EUA, 190 no Brasil). Unidades identificadas por dados publicos do OpenStreetMap; telefones podem estar ausentes da base colaborativa. Confirme o atendimento presencial antes de se deslocar.';
  }
}

// Trava contra geracao concorrente: dois cliques (ou retomada + clique)
// registravam dois protocolos e o segundo sobrescrevia o DOM antes da
// captura da primeira — o arquivo saia com um protocolo e o documento
// com outro. So e permitida UMA geracao por vez, por aba.
var _psgPdfEmCurso = false;
async function generatePDF() {
  if (!currentData || currentData.semDado) { psgMostrarErro('Conclua uma consulta antes de gerar o PDF.'); return; }
  var button = document.getElementById('btn-pdf');
  button.disabled = true;
  showLoading('Registrando o protocolo e preparando seu PDF...');
  try {
    var d = currentData, e = d.address || {}, inv = d.inventario || {}, ind = d.indice || {};
    var report = await registrarProtocolo(d);
    var protocol = report.protocolo, issued = report.emissao;
    var verification = location.origin + '/verificar/' + encodeURIComponent(protocol);
    await ensurePdfLibs();
    var qr = await QRCode.toDataURL(verification, { width: 256, margin: 1, errorCorrectionLevel: 'M' });
    var pdf = new jspdf.jsPDF({ unit: 'mm', format: 'a4' });
    pdf.setProperties({ title: 'Relatório ' + protocol, subject: e.fullAddress, author: 'Portal Segurança Global' });
    pdf.setTextColor(15, 35, 65);
    pdf.setFont('helvetica', 'bold'); pdf.setFontSize(18);
    pdf.text('Portal Segurança Global', 18, 22);
    pdf.setFontSize(14); pdf.text('Relatório de contexto urbano', 18, 31);
    pdf.setFont('helvetica', 'normal'); pdf.setFontSize(9);
    pdf.text('Documento informativo. Não é certidão oficial de criminalidade.', 18, 38);
    pdf.setFont('helvetica', 'bold'); pdf.setFontSize(12); pdf.text('Local consultado', 18, 53);
    pdf.setFont('helvetica', 'normal'); pdf.setFontSize(11);
    pdf.text(pdf.splitTextToSize(e.fullAddress || 'Endereço não informado', 118), 18, 61);
    var country = [e.city || e.cityNorm, e.state, e.country].filter(Boolean).join(', ');
    pdf.text(pdf.splitTextToSize(country || 'País não informado', 118), 18, 77);
    pdf.text('Coordenadas: ' + e.lat + ', ' + e.lng, 18, 89);
    pdf.text('CEP: ' + (e.cep || 'não informado pela fonte'), 18, 96);
    pdf.setFont('helvetica', 'bold'); pdf.text('Índice de contexto urbano: ' + ind.valor + '/100', 18, 110);
    pdf.setFont('helvetica', 'normal'); pdf.setFontSize(9);
    pdf.text(pdf.splitTextToSize('Classificação: ' + (ind.faixa || 'Não informada') + '. O índice mede a presença de recursos urbanos mapeados; não mede criminalidade nem garante segurança.', 118), 18, 117);
    pdf.addImage(qr, 'PNG', 145, 47, 44, 44);
    pdf.setFontSize(9); pdf.text('QR de verificação', 151, 96);
    pdf.setFont('helvetica', 'bold'); pdf.setFontSize(11);
    pdf.text(pdf.splitTextToSize('Protocolo: ' + protocol, 170), 18, 139);
    pdf.setFont('helvetica', 'normal');
    pdf.text('Emissão: ' + new Date(issued).toLocaleString('pt-BR'), 18, 147);
    pdf.setFont('helvetica', 'bold'); pdf.setFontSize(12); pdf.text('Dados reais usados nesta consulta', 18, 165);
    pdf.setFont('helvetica', 'normal'); pdf.setFontSize(10);
    var rows = [
      ['Escolas e creches', inv.escolas], ['Unidades de saúde', inv.saude],
      ['Unidades policiais', inv.unidadesPoliciais], ['Pontos de ônibus', inv.pontosOnibus],
      ['Comércios', inv.comercios], ['Câmeras mapeadas', inv.cameras]
    ];
    var y = 174;
    rows.forEach(function(row) {
      var value = row[1] && Number.isFinite(row[1].n) ? row[1].n : 'Não informado';
      pdf.text(row[0] + ': ' + value, 22, y);
      y += 7;
    });
    pdf.setFontSize(9);
    var fonteEntorno = d.fonte && d.fonte.nome ? d.fonte.nome : 'OpenStreetMap';
    var coletaEntorno = d.fonte && d.fonte.coletadoEm ? d.fonte.coletadoEm : 'não informada';
    pdf.text(pdf.splitTextToSize('Fonte do endereço: ' + (e.fonte || 'OpenStreetMap/Nominatim') + '. Fonte do entorno: ' + fonteEntorno + '. Coleta: ' + coletaEntorno + '. Cobertura colaborativa; ausência de registros não significa ausência de serviços.', 170), 18, 220);
    pdf.addPage();
    pdf.setFont('helvetica', 'bold'); pdf.setFontSize(14); pdf.text('Critérios, limites e verificação', 18, 22);
    pdf.setFont('helvetica', 'normal'); pdf.setFontSize(10);
    var pillars = ind.dimensoes || {};
    var explanation = [
      'Índice de contexto urbano: ' + ind.valor + '/100.',
      'Serviços e comércio: ' + (pillars.servicos == null ? 'não informado' : pillars.servicos + '/100') + '.',
      'Mobilidade e transporte: ' + (pillars.mobilidade == null ? 'não informado' : pillars.mobilidade + '/100') + '.',
      'Segurança e emergência (presença de serviços mapeados): ' + (pillars.seguranca == null ? 'não informado' : pillars.seguranca + '/100') + '.',
      '',
      'Este relatório não usa dados pessoais, CPF, antecedentes criminais ou ocorrências policiais. O índice não é estatística oficial de crimes e não deve ser usado para discriminar pessoas ou locais.',
      '',
      'Verifique o documento pelo endereço abaixo. O protocolo e os dados apresentados na verificação devem corresponder aos deste PDF.',
      verification
    ];
    pdf.text(pdf.splitTextToSize(explanation.join('\n'), 170), 18, 35);
    var pages = pdf.getNumberOfPages();
    for (var i = 1; i <= pages; i++) {
      pdf.setPage(i); pdf.setFontSize(8); pdf.setTextColor(80, 80, 80);
      pdf.text(protocol + ' · Página ' + i + ' de ' + pages + ' · portalsegurancaglobal.com.br', 18, 288);
    }
    pdf.save('relatorio-' + protocol + '.pdf');
    psgToast('PDF da consulta gerado com protocolo ' + protocol + '.');
  } catch (error) {
    psgMostrarErro('Não foi possível gerar o PDF: ' + error.message + ' Tente novamente.');
  } finally { hideLoading(); button.disabled = false; }
}


// ============================================================
// SHARE â€” painel de compartilhamento em redes sociais
// ============================================================
var SHARE_SITE_URL = 'https://portalsegurancaglobal.com.br';

var shareI18n = {
  pt: { title: 'Compartilhar Resultado', sub: 'Envie esta analise de seguranca para quem precisa saber',
    score: 'Indice de Contexto Urbano', at: 'em', cta: 'Veja o contexto urbano de qualquer endereco do mundo:',
    copy: 'Copiar link', copyMsg: 'Copiar mensagem', copied: 'Copiado com sucesso!',
    native: 'Mais opcoes', email: 'E-mail', cancel: 'Fechar', preview: 'Previa da mensagem',
    safe: 'AMPLO', mod: 'MODERADO', crit: 'POUCOS RECURSOS', subject: 'Contexto Urbano \u2014 Portal Seguranca Global' },
  en: { title: 'Share Result', sub: 'Send this safety analysis to those who need to know',
    score: 'Urban Context Index', at: 'at', cta: 'Check the urban context of any address in the world:',
    copy: 'Copy link', copyMsg: 'Copy message', copied: 'Copied successfully!',
    native: 'More options', email: 'Email', cancel: 'Close', preview: 'Message preview',
    safe: 'BROAD', mod: 'MODERATE', crit: 'LIMITED', subject: 'Urban Context \u2014 Global Security Portal' },
  es: { title: 'Compartir Resultado', sub: 'Envie este analisis de contexto urbano a quien necesite saberlo',
    score: 'Indice de Contexto Urbano', at: 'en', cta: 'Consulte el contexto urbano de cualquier direccion del mundo:',
    copy: 'Copiar enlace', copyMsg: 'Copiar mensaje', copied: 'Copiado con exito!',
    native: 'Mas opciones', email: 'Correo', cancel: 'Cerrar', preview: 'Vista previa del mensaje',
    safe: 'AMPLIO', mod: 'MODERADO', crit: 'POCOS RECURSOS', subject: 'Contexto Urbano \u2014 Portal Seguridad Global' }
};

function openShare() {
  if (!currentData) return alert('Pesquise um local antes de compartilhar.');
  var lang = window.PSG_LANG || 'pt';
  var ui = shareI18n[lang] || shareI18n.pt;
  var indShare = currentData.indice || {};
  var vShare = indShare.valor;
  var scoreText = vShare == null ? 'sem dado' : (vShare >= 70 ? ui.safe : vShare >= 40 ? ui.mod : ui.crit);
  var msg = "*" + ui.subject + "*\n\n"
    + "\uD83D\uDCCD " + currentData.address.fullAddress + "\n"
    + "\uD83C\uDFD9\uFE0F " + ui.score + ": *" + (vShare == null ? 'sem dado' : vShare + "/100") + "* (" + scoreText + ")\n\n"
    + ui.cta + "\n"
    + SHARE_SITE_URL + "?q=" + encodeURIComponent(currentData.address.fullAddress);

  document.getElementById('share-title').textContent = ui.title;
  document.getElementById('share-sub').textContent = ui.sub;
  document.getElementById('share-preview-text').textContent = msg;
  document.getElementById('share-copy-link-text').textContent = ui.copy;
  document.getElementById('share-copy-msg-text').textContent = ui.copyMsg;
  document.getElementById('share-native-text').textContent = ui.native;
  document.getElementById('share-cancel').textContent = ui.cancel;
  document.getElementById('share-preview-label').textContent = ui.preview;
  document.getElementById('share-email-text').textContent = ui.email;
  document.getElementById('share-copied-text').textContent = ui.copied;
  document.getElementById('share-overlay').style.display = 'flex';
  setTimeout(function() { document.getElementById('share-overlay').classList.add('active'); }, 10);
}

function closeShare() {
  document.getElementById('share-overlay').classList.remove('active');
  setTimeout(function() { document.getElementById('share-overlay').style.display = 'none'; }, 260);
}

function copyToClipboard(text, btnId) {
  navigator.clipboard.writeText(text).then(function() {
    var btn = document.getElementById(btnId);
    var old = btn.textContent;
    var lang = window.PSG_LANG || 'pt';
    btn.textContent = shareI18n[lang].copied;
    btn.classList.add('success');
    setTimeout(function() { btn.textContent = old; btn.classList.remove('success'); }, 2000);
  });
}

function copyShareLink() {
  var url = SHARE_SITE_URL + "?q=" + encodeURIComponent(currentData.address.fullAddress);
  copyToClipboard(url, 'share-copy-link');
}

function copyShareMsg() {
  var msg = document.getElementById('share-preview-text').textContent;
  copyToClipboard(msg, 'share-copy-msg');
}

function nativeShare() {
  var msg = document.getElementById('share-preview-text').textContent;
  var url = SHARE_SITE_URL + "?q=" + encodeURIComponent(currentData.address.fullAddress);
  if (navigator.share) {
    navigator.share({ title: 'Portal Seguranca Global', text: msg, url: url }).catch(function() {});
  } else {
    window.location.href = "mailto:?subject=" + encodeURIComponent(shareI18n[window.PSG_LANG || 'pt'].subject) + "&body=" + encodeURIComponent(msg);
  }
}

function shareToNetwork(net) {
  if (!net || !currentData) return;
  var lang = window.PSG_LANG || 'pt';
  var ui = shareI18n[lang] || shareI18n.pt;
  var url = SHARE_SITE_URL + "?q=" + encodeURIComponent(currentData.address.fullAddress);
  var msg = document.getElementById('share-preview-text').textContent || '';
  var textOnly = msg.split(url)[0].trim();
  var href = null, sameWindow = false;
  switch (net) {
    case 'whatsapp': href = 'https://api.whatsapp.com/send?text=' + encodeURIComponent(msg); break;
    case 'telegram': href = 'https://t.me/share/url?url=' + encodeURIComponent(url) + '&text=' + encodeURIComponent(textOnly); break;
    case 'twitter':  href = 'https://twitter.com/intent/tweet?text=' + encodeURIComponent(textOnly) + '&url=' + encodeURIComponent(url); break;
    case 'facebook': href = 'https://www.facebook.com/sharer/sharer.php?u=' + encodeURIComponent(url); break;
    case 'linkedin': href = 'https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(url); break;
    case 'reddit':   href = 'https://www.reddit.com/submit?url=' + encodeURIComponent(url) + '&title=' + encodeURIComponent(ui.subject); break;
    case 'email':    href = 'mailto:?subject=' + encodeURIComponent(ui.subject) + '&body=' + encodeURIComponent(msg); sameWindow = true; break;
    case 'sms':      href = 'sms:?&body=' + encodeURIComponent(msg); sameWindow = true; break;
  }
  if (!href) return;
  if (sameWindow) { window.location.href = href; }
  else { window.open(href, '_blank', 'noopener'); }
}

// ============================================================
// UTILS
// ============================================================
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

function showLoading(text) {
  const overlay = document.getElementById('loading-overlay');
  overlay.querySelector('.loading-text').textContent = text;
  overlay.classList.remove('hidden');
}

function updateLoading(text) { document.getElementById('loading-overlay').querySelector('.loading-text').textContent = text; }
function hideLoading() { document.getElementById('loading-overlay').classList.add('hidden'); }

function termsAccepted() { return localStorage.getItem('psg_terms_accepted') === 'true'; }
function acceptTerms() {
  localStorage.setItem('psg_terms_accepted', 'true');
  document.getElementById('terms-overlay').classList.remove('active');
  if (window._pendingSearch) { window._pendingSearch = false; handleSearch(); }
  if (window._pendingMapSearch) { window._pendingMapSearch = false; openMapSearch(); }
  if (window._pendingGpsSearch) { window._pendingGpsSearch = false; searchByGps(); }
}
function showTermsModal() { var el = document.getElementById('terms-overlay'); el.classList.remove('hidden'); el.classList.add('active'); }

// ============================================================
// MOBILE UX IMPROVEMENTS
// ============================================================
(function() {
  function initMobileUX() {
    var btn = document.getElementById('back-to-top');
    if (btn) {
      var toggleBtn = function() {
        if (window.scrollY > 420) { btn.classList.add('show'); }
        else { btn.classList.remove('show'); }
      };
      window.addEventListener('scroll', toggleBtn, { passive: true });
      toggleBtn();
    }
    var resizeTimer = null;
    var refreshMap = function() {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function() {
        try { if (typeof map !== 'undefined' && map) map.invalidateSize(); } catch (e) {}
      }, 250);
    };
    window.addEventListener('resize', refreshMap, { passive: true });
    window.addEventListener('orientationchange', refreshMap, { passive: true });
    var input = document.getElementById('search-input');
    if (input) {
      input.addEventListener('keydown', function(e) {
        if (e.key === 'Enter') { input.blur(); }
      });
    }
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', initMobileUX); }
  else { initMobileUX(); }
})();

// ============================================================
// MANUAL MULTILINGUE
// Abre no idioma do pais clicado na bandeira
// ============================================================
(function() {
  var MANUAL_I18N = {
    pt: {
      title: 'Manual de Instrucoes',
      steps: [
        { h: 'Digite um local', p: 'Use CEP, endereco completo, coordenadas GPS ou o nome de uma rodovia de qualquer pais do mundo.' },
        { h: 'Escolha no mapa (opcional)', p: 'Toque no botao do mapa para selecionar um ponto exato no globo.' },
        { h: 'Veja o Indice de Contexto Urbano', p: 'Nota calculada a partir de dados abertos do OpenStreetMap, com fonte e data em cada numero, alem de relogio mundial com fuso horario do local e noticias do pais selecionado nas bandeiras.' },
        { h: 'Rodovias: pedagios, radares e limite', p: 'Ao pesquisar uma rodovia, o portal mostra pedagios, radares e camaras num raio de 8 km e o limite de velocidade da via mais proxima.' },
        { h: 'GPS de Estradas', p: 'Traca a rota ate o seu destino com navegacao guiada por voz e avisos automaticos de camaras, radares e pedagios a frente. Funciona offline apos tracar a rota: a navegacao por voz e o mapa ficam salvos no seu aparelho.' },
        { h: 'Rios e mares: avisos nauticos', p: 'Perto da agua, o portal mostra os corpos d\u2019agua proximos, as condicoes do mar (ondas e temperatura) e as orientacoes da Marinha e das autoridades de navegacao. Tudo entra tambem no relatorio PDF.' },
        { h: 'Rastreamento seguro', p: 'Veja como rastrear carros, pessoas e pets de forma simples e segura, com orientacoes e boas praticas.' },
        { h: 'Zona Rural', p: 'A pagina Zona Rural consulta a criminalidade do campo por CEP: indice de exposicao, roubo de gado e maquinario, mapa de fazendas, delegacias e rodovias vicinais, estatisticas por municipio, alertas de invasao de terra e dicas de protecao para fazendas e sitios.' },
        { h: 'Compartilhe ou baixe o PDF', p: 'Envie a analise por WhatsApp, Telegram, e-mail e redes sociais, ou baixe o relatorio PDF gratuito com QR de verificacao, fundamentacao legal e avisos oficiais.' },
        { h: 'Caminhada Segura', p: 'Na pagina Caminhada Segura, toque em iniciar, envie o link por WhatsApp e o responsavel acompanha sua rota em tempo real, com botao de emergencia.' },
        { h: 'Central de Noticias e atualizacao automatica', p: 'A pagina Noticias traz artigos e manchetes atualizadas automaticamente: camaras, protecao pessoal, pets, bikes, motos e carros. O portal tambem se atualiza sozinho, sem precisar recarregar.' },
        { h: 'Importante', p: 'Nao consultamos CPF, CNPJ, RG ou dados pessoais. Use apenas enderecos.' }
      ]
    },
    en: {
      title: 'User Manual',
      steps: [
        { h: 'Enter a location', p: 'Use a ZIP/postcode, full address, GPS coordinates, or a highway name from anywhere in the world.' },
        { h: 'Pick on the map (optional)', p: 'Tap the map button to select an exact point on the globe.' },
        { h: 'See the Urban Context Index', p: 'A score built from open OpenStreetMap data, with source and date on every number, plus a world clock with local timezone, and news for the country selected in the flags.' },
        { h: 'Highways: tolls, radars and limits', p: 'When you search a highway, the portal shows tolls, radars and speed cameras within 8 km, plus the speed limit of the nearest road.' },
        { h: 'Road GPS', p: 'Trace your route with voice-guided navigation and automatic warnings of cameras, radars and tolls ahead. Works offline after tracing the route: voice navigation and the map are saved on your device.' },
        { h: 'Rivers and seas: nautical warnings', p: 'Near water, the portal shows nearby water bodies, sea conditions (waves and temperature) and guidance from navies and navigation authorities. Everything is also included in the PDF report.' },
        { h: 'Safe tracking', p: 'Learn how to track cars, people and pets in a simple and safe way, with guidance and best practices.' },
        { h: 'Rural Zone', p: 'The Rural Zone page looks up countryside crime by ZIP code: exposure index, cattle and machinery theft, map of farms, police stations and vicinal roads, statistics by municipality, land invasion alerts and protection tips for farms.' },
        { h: 'Share or download the PDF', p: 'Send the analysis via WhatsApp, Telegram, email and social networks, or download the free PDF report with verification QR code, legal basis and official notices.' },
        { h: 'Safe Walk', p: 'On the Safe Walk page, tap start, share the link via WhatsApp, and a guardian follows your route in real time with an emergency button.' },
        { h: 'News hub and auto-update', p: 'The News page brings articles and automatically updated headlines: cameras, personal protection, pets, bikes, motorcycles and cars. The portal also updates itself, no reload needed.' },
        { h: 'Important', p: 'We do not query ID, tax or personal records. Use addresses only.' }
      ]
    },
    es: {
      title: 'Manual de Instrucciones',
      steps: [
        { h: 'Escriba un lugar', p: 'Use código postal, dirección completa, coordenadas GPS o el nombre de una carretera de cualquier país del mundo.' },
        { h: 'Elija en el mapa (opcional)', p: 'Toque el botón del mapa para seleccionar un punto exacto en el globo.' },
        { h: 'Vea el Indice de Contexto Urbano', p: 'Nota calculada a partir de datos abiertos de OpenStreetMap, con fuente y fecha en cada numero, ademas de reloj mundial con huso horario local y noticias del país seleccionado en las banderas.' },
        { h: 'Carreteras: peajes, radares y límites', p: 'Al buscar una carretera, el portal muestra peajes, radares y cámaras en un radio de 8 km y el límite de velocidad de la vía más cercana.' },
        { h: 'GPS de Carreteras', p: 'Trace su ruta con navegación guiada por voz y avisos automáticos de cámaras, radares y peajes más adelante. Funciona sin conexión tras trazar la ruta: la navegación por voz y el mapa quedan guardados en su dispositivo.' },
        { h: 'Ríos y mares: avisos náuticos', p: 'Cerca del agua, el portal muestra los cuerpos de agua cercanos, las condiciones del mar (olas y temperatura) y las orientaciones de la Marina y las autoridades de navegación. Todo también entra en el informe PDF.' },
        { h: 'Rastreo seguro', p: 'Vea cómo rastrear coches, personas y mascotas de forma simple y segura, con orientaciones y buenas prácticas.' },
        { h: 'Zona Rural', p: 'La página Zona Rural consulta la criminalidad del campo por código postal: índice de exposición, robo de ganado y maquinaria, mapa de granjas, comisarías y carreteras vecinales, estadísticas por municipio, alertas de invasión de tierras y consejos de protección para fincas.' },
        { h: 'Comparta o descargue el PDF', p: 'Envíe el análisis por WhatsApp, Telegram, correo electrónico y redes sociales, o descargue el informe PDF gratuito con QR de verificación, fundamentación legal y avisos oficiales.' },
        { h: 'Caminata Segura', p: 'En la página Caminata Segura, toque iniciar, envíe el enlace por WhatsApp y el responsable acompaña su ruta en tiempo real, con botón de emergencia.' },
        { h: 'Centro de Noticias y actualización automática', p: 'La página de Noticias trae artículos y titulares actualizados automáticamente: cámaras, protección personal, mascotas, bicicletas, motos y coches. El portal también se actualiza solo, sin necesidad de recargar.' },
        { h: 'Importante', p: 'No consultamos documentos ni datos personales. Use solo direcciones.' }
      ]
    },
    fr: {
      title: "Manuel d'Instructions",
      steps: [
        { h: 'Saisissez un lieu', p: 'Utilisez un code postal, une adresse complète, des coordonnées GPS ou le nom d\u2019une route de n\u2019importe quel pays du monde.' },
        { h: 'Choisissez sur la carte (facultatif)', p: 'Touchez le bouton carte pour sélectionner un point exact sur le globe.' },
        { h: 'Consultez l\u2019Indice de contexte urbain', p: 'Note calculée à partir des données ouvertes d’OpenStreetMap, avec source et date pour chaque chiffre, plus une horloge mondiale avec le fuseau horaire local et les actualités du pays choisi dans les drapeaux.' },
        { h: 'Routes : péages, radars et limites', p: 'Lors d\u2019une recherche de route, le portail affiche les péages, radars et caméras dans un rayon de 8 km, ainsi que la limite de vitesse de la route la plus proche.' },
        { h: 'GPS Routier', p: 'Tracez votre itinéraire avec une navigation vocale et des avertissements automatiques des caméras, radars et péages à venir. Fonctionne hors connexion après avoir tracé l\u2019itinéraire : la navigation vocale et la carte restent enregistrées sur votre appareil.' },
        { h: 'Rivières et mers : avis nautiques', p: 'Près de l\u2019eau, le portail affiche les plans d\u2019eau proches, les conditions de la mer (vagues et température) et les recommandations de la Marine et des autorités de navigation. Tout figure aussi dans le rapport PDF.' },
        { h: 'Suivi sécurisé', p: 'Découvrez comment suivre voitures, personnes et animaux de compagnie de manière simple et sûre, avec conseils et bonnes pratiques.' },
        { h: 'Zone Rurale', p: 'La page Zone Rurale consulte la criminalité rurale par code postal : indice d\u2019exposition, vol de bétail et de machines, carte des fermes, commissariats et routes vicinales, statistiques par commune, alertes d\u2019invasion de terres et conseils de protection pour les fermes.' },
        { h: 'Partagez ou téléchargez le PDF', p: 'Envoyez l\u2019analyse par WhatsApp, Telegram, e-mail et réseaux sociaux, ou téléchargez le rapport PDF gratuit avec QR de vérification, base légale et avis officiels.' },
        { h: 'Marche Sécurisée', p: 'Sur la page Marche Sécurisée, touchez démarrer, envoyez le lien par WhatsApp et un proche suit votre trajet en temps réel, avec bouton d\u2019urgence.' },
        { h: 'Centre d\u2019actualités et mise à jour automatique', p: 'La page Actualités propose des articles et des titres mis à jour automatiquement : caméras, protection personnelle, animaux, vélos, motos et voitures. Le portail se met aussi à jour tout seul, sans rechargement.' },
        { h: 'Important', p: 'Nous ne consultons aucun document ni donnée personnelle. Utilisez uniquement des adresses.' }
      ]
    },
    de: {
      title: 'Bedienungsanleitung',
      steps: [
        { h: 'Or eingeben', p: 'Verwenden Sie Postleitzahl, vollständige Adresse, GPS-Koordinaten oder den Namen einer Straße aus der ganzen Welt.' },
        { h: 'Auf der Karte wählen (optional)', p: 'Tippen Sie auf die Karten-Schaltfläche, um einen genauen Punkt auf dem Globus auszuwählen.' },
        { h: 'Stadtkontext-Index ansehen', p: 'Note aus offenen OpenStreetMap-Daten, mit Quelle und Datum bei jeder Zahl, dazu Weltuhr mit lokaler Zeitzone und Nachrichten des in den Flaggen gewählten Landes.' },
        { h: 'Straßen: Maut, Blitzer und Limits', p: 'Bei der Suche nach einer Straße zeigt das Portal Mautstellen, Blitzer und Kameras im Umkreis von 8 km sowie das Tempolimit der nächsten Straße.' },
        { h: 'Straßen-GPS', p: 'Route planen mit sprachgeführter Navigation und automatischen Warnungen vor Kameras, Blitzern und Mautstellen. Funktioniert offline, nachdem die Route geplant wurde: Sprachnavigation und Karte werden auf dem Gerät gespeichert.' },
        { h: 'Flüsse und Meere: nautische Warnungen', p: 'In Wassernähe zeigt das Portal nahegelegene Gewässer, Meeresbedingungen (Wellen und Temperatur) sowie Hinweise der Marine und der Schifffahrtsbehörden. Alles steht auch im PDF-Bericht.' },
        { h: 'Sicheres Tracking', p: 'Erfahren Sie, wie Sie Autos, Personen und Haustiere einfach und sicher orten können, mit Tipps und bewährten Methoden.' },
        { h: 'Ländliche Zone', p: 'Die Seite Ländliche Zone prüft die Kriminalität auf dem Land per Postleitzahl: Expositionsindex, Vieh- und Maschinendiebstahl, Karte von Höfen, Polizeistationen und Nebenstraßen, Statistiken pro Gemeinde, Warnungen vor Landbesetzungen und Schutztipps für Höfe.' },
        { h: 'Teilen oder PDF herunterladen', p: 'Senden Sie die Analyse per WhatsApp, Telegram, E-Mail und sozialen Netzwerken oder laden Sie den kostenlosen PDF-Bericht mit Verifizierungs-QR-Code, Rechtsgrundlage und offiziellen Hinweisen herunter.' },
        { h: 'Sicherer Spaziergang', p: 'Auf der Seite Sicherer Spaziergang starten Sie die Freigabe, senden den Link per WhatsApp, und eine Vertrauensperson verfolgt Ihre Route in Echtzeit - mit Notfallknopf.' },
        { h: 'News-Center und Auto-Update', p: 'Die News-Seite bietet Artikel und automatisch aktualisierte Schlagzeilen: Kameras, Personenschutz, Haustiere, Fahrr\u00e4der, Motorr\u00e4der und Autos. Das Portal aktualisiert sich auch von selbst, ohne Neuladen.' },
        { h: 'Wichtig', p: 'Wir fragen keine Ausweise oder persönlichen Daten ab. Verwenden Sie nur Adressen.' }
      ]
    },
    it: {
      title: 'Manuale di Istruzioni',
      steps: [
        { h: 'Digita un luogo', p: 'Usa CAP, indirizzo completo, coordinate GPS o il nome di una strada di qualsiasi paese del mondo.' },
        { h: 'Scegli sulla mappa (facoltativo)', p: 'Tocca il pulsante mappa per selezionare un punto esatto sul globo.' },
        { h: 'Guarda l\u2019Indice di contesto urbano', p: 'Punteggio calcolato dai dati aperti di OpenStreetMap, con fonte e data per ogni numero, oltre a orologio mondiale con fuso orario locale e notizie del paese scelto nelle bandiere.' },
        { h: 'Strade: pedaggi, autovelox e limiti', p: 'Cercando una strada, il portale mostra pedaggi, autovelox e telecamere in un raggio di 8 km e il limite di velocità della strada più vicina.' },
        { h: 'GPS Stradale', p: 'Traccia il percorso con navigazione vocale e avvisi automatici di telecamere, autovelox e pedaggi davanti a te. Funziona offline dopo aver tracciato il percorso: la navigazione vocale e la mappa restano salvate sul tuo dispositivo.' },
        { h: 'Fiumi e mari: avvisi nautici', p: 'Vicino all\u2019acqua, il portale mostra i corpi idrici vicini, le condizioni del mare (onde e temperatura) e le indicazioni della Marina e delle autorità di navigazione. Tutto entra anche nel rapporto PDF.' },
        { h: 'Tracciamento sicuro', p: 'Scopri come tracciare auto, persone e animali domestici in modo semplice e sicuro, con consigli e buone pratiche.' },
        { h: 'Zona Rurale', p: 'La pagina Zona Rurale consulta la criminalità rurale per CAP: indice di esposizione, furto di bestiame e macchinari, mappa di fattorie, commissariati e strade vicinali, statistiche per comune, avvisi di invasione di terreni e consigli di protezione per aziende agricole.' },
        { h: 'Condividi o scarica il PDF', p: 'Invia l\u2019analisi via WhatsApp, Telegram, e-mail e social network, oppure scarica il rapporto PDF gratuito con QR di verifica, base legale e avvisi ufficiali.' },
        { h: 'Camminata Sicura', p: 'Nella pagina Camminata Sicura, tocca avvia, invia il link via WhatsApp e un responsabile segue il tuo percorso in tempo reale, con pulsante di emergenza.' },
        { h: 'Centro Notizie e aggiornamento automatico', p: 'La pagina Notizie porta articoli e titoli aggiornati automaticamente: telecamere, protezione personale, animali, bici, moto e auto. Il portale si aggiorna anche da solo, senza ricaricare.' },
        { h: 'Importante', p: 'Non consultiamo documenti o dati personali. Usa solo indirizzi.' }
      ]
    },
    zh: {
      title: '使用手册',
      steps: [
        { h: '输入地点', p: '输入邮政编码、完整地址、GPS坐标或世界任何国家的公路名称。' },
        { h: '在地图上选择（可选）', p: '点击地图按钮选择地球上的精确位置。' },
        { h: '查看安全评分', p: '基于开放数据计算的安全评分，还包括事件地图、当地时间的世界时钟，以及所选国家（旗帜）的新闻。' },
        { h: '公路：收费、雷达与限速', p: '搜索公路时，门户网站会显示8公里范围内的收费站、测速雷达和摄像头，以及最近道路的限速。' },
        { h: '公路GPS', p: '规划路线，配语音导航，并自动提醒前方的摄像头、测速雷达和收费站。规划路线后可离线使用：语音导航和地图会保存在您的设备上。' },
        { h: '河流与海洋：航行警报', p: '靠近水域时，门户网站会显示附近水域、海况（海浪和温度），以及海军和航行当局的指引。所有内容也会写入PDF报告。' },
        { h: '安全追踪', p: '了解如何以简单安全的方式追踪汽车、人员和宠物，附指引和最佳实践。' },
        { h: '农村地区', p: '农村地区页面按邮政编码查询乡村治安：暴露指数、牲畜和机械盗窃、农场地图、警察局和乡间道路、市镇统计、土地入侵警报以及农场防护建议。' },
        { h: '分享或下载PDF', p: '通过WhatsApp、Telegram、电子邮件和社交网络发送分析，或下载免费PDF报告，含验证二维码、法律依据和官方公告。' },
        { h: '安全散步', p: '在安全散步页面点击开始，通过WhatsApp发送链接，家人即可实时跟踪您的路线，并配有紧急按钮。' },
        { h: '新闻中心与自动更新', p: '新闻页面提供自动更新的文章和头条：摄像头、个人防护、宠物、自行车、摩托车和汽车。门户网站也会自动更新，无需重新加载。' },
        { h: '重要提示', p: '我们不查询证件号码或个人数据。请仅使用地址。' }
      ]
    },
    ja: {
      title: '取扱説明書',
      steps: [
        { h: '場所を入力', p: '郵便番号、住所、GPS座標、または世界中の道路名を入力してください。' },
        { h: '地図で選択（任意）', p: '地図ボタンをタップして地球上の正確な地点を選択します。' },
        { h: '安全スコアを確認', p: '公開データに基づく安全スコアのほか、事件マップ、現地タイムゾーン付きの世界時計、旗で選んだ国のニュースを提供します。' },
        { h: '道路：料金・レーダー・速度制限', p: '道路を検索すると、8km圏内の料金所、速度違反取締装置（オービス）とカメラ、および最寄り道路の速度制限を表示します。' },
        { h: '道路GPS', p: '音声ナビゲーション付きのルート案内と、前方のカメラ・オービス・料金所の自動警告機能。ルート作成後はオフラインでも動作します。音声ナビと地図は端末に保存されます。' },
        { h: '川と海：海難警報', p: '水辺では、近くの水域、海の状態（波と水温）、海軍および航海当局の指針を表示します。すべてPDFレポートにも含まれます。' },
        { h: '安全な追跡', p: '車、人、ペットを簡単かつ安全に追跡する方法を、ガイドとベストプラクティスとともに紹介します。' },
        { h: '農村ゾーン', p: '農村ゾーンのページでは、郵便番号で地方の犯罪状況を確認できます：家畜や農機械の盗難、農場・交番・生活道路の地図、市町村ごとの統計、土地侵入の警報、農場の防護アドバイス。' },
        { h: '共有またはPDFダウンロード', p: 'WhatsApp、Telegram、メール、SNSで分析を送信、または検証QRコード、法的根拠、公式通知付きの無料PDFレポートをダウンロードできます。' },
        { h: '安全な散歩', p: '安全な散歩ページで開始をタップし、WhatsAppでリンクを送ると、家族が緊急ボタン付きでルートをリアルタイムで追跡できます。' },
        { h: 'ニュースセンターと自動更新', p: 'ニュースページは、カメラ、身辺保護、ペット、自転車、バイク、自動車に関する記事と自動更新される見出しを提供します。ポータル自体も再読み込みなしで自動更新されます。' },
        { h: '重要', p: '個人番号や個人データは照会しません。住所のみをご利用ください。' }
      ]
    },
    ar: {
      title: 'دليل الاستخدام',
      steps: [
        { h: 'أدخل الموقع', p: 'أدخل الرمز البريدي أو العنوان الكامل أو إحداثيات GPS أو اسم طريق من أي دولة في العالم.' },
        { h: 'اختر على الخريطة (اختياري)', p: 'اضغط على زر الخريطة لاختيار نقطة دقيقة على الكرة الأرضية.' },
        { h: 'اطّلع على درجة الأمان', p: 'درجة أمان محسوبة من البيانات المفتوحة، مع خريطة الحوادث وساعة عالمية بالتوقيت المحلي وأخبار الدولة المختارة في الأعلام.' },
        { h: 'الطرق: الرسوم والرادارات والحدود', p: 'عند البحث عن طريق، يعرض البوابة الرسوم ورادارات السرعة والكاميرات في نطاق 8 كم، وحد السرعة لأقرب طريق.' },
        { h: 'GPS الطرق', p: 'ارسم مسارك مع ملاحة صوتية وتحذيرات تلقائية من الكاميرات والرادارات ومراكز الرسوم أمامك. يعمل دون اتصال بالإنترنت بعد رسم المسار: الملاحة الصوتية والخريطة محفوظتان على جهازك.' },
        { h: 'الأنهار والبحار: تحذيرات ملاحية', p: 'قرب الماء، يعرض البوابة المسطحات المائية القريبة وحالة البحر (الأمواج ودرجة الحرارة) وإرشادات البحرية وسلطات الملاحة. كل ذلك يرد أيضًا في تقرير PDF.' },
        { h: 'التتبع الآمن', p: 'تعرّف على كيفية تتبع السيارات والأشخاص والحيوانات الأليفة بطريقة بسيطة وآمنة، مع إرشادات وأفضل الممارسات.' },
        { h: 'المنطقة الريفية', p: 'صفحة المنطقة الريفية تستعلم عن الجريمة في الريف بالرمز البريدي: مؤشر التعرض، سرقة الماشية والآلات، خريطة المزارع ومراكز الشرطة والطرق الريفية، إحصاءات حسب البلدية، تنبيهات غزو الأراضي ونصائح حماية المزارع.' },
        { h: 'شارك أو حمّل ملف PDF', p: 'أرسل التحليل عبر واتساب وتيليجرام والبريد الإلكتروني والشبكات الاجتماعية، أو حمّل تقرير PDF المجاني مع رمز تحقق QR والأساس القانوني والإعلانات الرسمية.' },
        { h: 'المشي الآمن', p: 'في صفحة المشي الآمن، اضغط ابدأ وأرسل الرابط عبر واتساب ليتابع أحد المسؤولين مسارك في الوقت الفعلي مع زر الطوارئ.' },
        { h: 'مركز الأخبار والتحديث التلقائي', p: 'تقدم صفحة الأخبار مقالات وعناوين تُحدَّث تلقائيًا: الكاميرات، الحماية الشخصية، الحيوانات الأليفة، الدراجات، الدراجات النارية والسيارات. كما يتحدث البوابة تلقائيًا دون إعادة تحميل.' },
        { h: 'مهم', p: 'لا نستعلم عن أرقام الهوية أو البيانات الشخصية. استخدم العناوين فقط.' }
      ]
    },
    ru: {
      title: 'Руководство пользователя',
      steps: [
        { h: 'Введите место', p: 'Введите почтовый индекс, полный адрес, GPS-координаты или название шоссе из любой страны мира.' },
        { h: 'Выберите на карте (необязательно)', p: 'Нажмите кнопку карты, чтобы выбрать точную точку на глобусе.' },
        { h: 'Индекс городского контекста', p: 'Оценка на основе открытых данных OpenStreetMap, с источником и датой для каждого числа, мировые часы с местным часовым поясом и новости страны, выбранной во флажках.' },
        { h: 'Шоссе: платные дороги, радары и лимиты', p: 'При поиске шоссе портал показывает платные пункты, радары и камеры в радиусе 8 км, а также ограничение скорости ближайшей дороги.' },
        { h: 'Дорожный GPS', p: 'Проложите маршрут с голосовой навигацией и автоматическими предупреждениями о камерах, радарах и платных пунктах впереди. Работает офлайн после прокладки маршрута: голосовая навигация и карта сохраняются на устройстве.' },
        { h: 'Реки и моря: морские предупреждения', p: 'Рядом с водой портал показывает ближайшие водоёмы, состояние моря (волны и температура) и рекомендации ВМФ и навигационных властей. Всё это также входит в PDF-отчёт.' },
        { h: 'Безопасное отслеживание', p: 'Узнайте, как отслеживать автомобили, людей и питомцев просто и безопасно, с рекомендациями и лучшими практиками.' },
        { h: 'Сельская зона', p: 'Страница Сельская зона проверяет преступность в деревне по почтовому индексу: индекс уязвимости, кражи скота и техники, карта ферм, полицейских участков и просёлочных дорог, статистика по муниципалитетам, предупреждения о захвате земель и советы по защите ферм.' },
        { h: 'Поделитесь или скачайте PDF', p: 'Отправьте анализ через WhatsApp, Telegram, электронную почту и соцсети или скачайте бесплатный PDF-отчёт с QR-кодом проверки, правовым обоснованием и официальными уведомлениями.' },
        { h: 'Безопасная прогулка', p: 'На странице «Безопасная прогулка» нажмите начать, отправьте ссылку через WhatsApp, и ответственный человек будет отслеживать ваш маршрут в реальном времени с кнопкой экстренной помощи.' },
        { h: 'Центр новостей и автообновление', p: 'Страница новостей предлагает статьи и автоматически обновляемые заголовки: камеры, личная защита, питомцы, велосипеды, мотоциклы и автомобили. Портал также обновляется сам, без перезагрузки.' },
        { h: 'Важно', p: 'Мы не запрашиваем документы или персональные данные. Используйте только адреса.' }
      ]
    },
    ko: {
      title: '사용 설명서',
      steps: [
        { h: '장소 입력', p: '우편번호, 전체 주소, GPS 좌표 또는 전 세계 어느 나라의 도로 이름이든 입력하세요.' },
        { h: '지도에서 선택 (선택 사항)', p: '지도 버튼을 눌러 지구본에서 정확한 지점을 선택하세요.' },
        { h: '안전 점수 확인', p: '공개 데이터 기반 안전 점수와 함께 사건 지도, 현지 시간대가 표시되는 세계 시계, 국기에서 선택한 나라의 뉴스를 제공합니다.' },
        { h: '도로: 통행료, 레이더, 제한 속도', p: '도로를 검색하면 8km 반경 내 통행료소, 속도 단속 카메라와 레이더, 그리고 가장 가까운 도로의 제한 속도를 표시합니다.' },
        { h: '도로 GPS', p: '음성 내비게이션으로 경로를 안내하고 전방의 카메라, 레이더, 통행료소를 자동으로 경고합니다. 경로를 만든 후에는 오프라인에서도 작동합니다. 음성 내비게이션과 지도가 기기에 저장됩니다.' },
        { h: '강과 바다: 해상 경보', p: '물가 근처에서는 주변 수역, 해상 상태(파도와 수온), 해군 및 항해 당국의 지침을 표시합니다. 모든 내용은 PDF 보고서에도 포함됩니다.' },
        { h: '안전한 추적', p: '안내와 모범 사례와 함께 자동차, 사람, 반려동물을 간단하고 안전하게 추적하는 방법을 알아보세요.' },
        { h: '농촌 지역', p: '농촌 지역 페이지는 우편번호로 시골 범죄를 조회합니다: 노출 지수, 가축 및 농기계 절도, 농장·경찰서·지방도로 지도, 시군구별 통계, 토지 침입 경보, 농장 보호 요령.' },
        { h: '공유 또는 PDF 다운로드', p: 'WhatsApp, Telegram, 이메일, 소셜 네트워크로 분석 결과를 보내거나 검증 QR 코드, 법적 근거, 공지 사항이 포함된 무료 PDF 보고서를 다운로드하세요.' },
        { h: '안전 산책', p: '안전 산책 페이지에서 시작을 누르고 WhatsApp으로 링크를 보내면 가족이 긴급 버튼과 함께 실시간으로 경로를 추적합니다.' },
        { h: '뉴스 센터와 자동 업데이트', p: '뉴스 페이지는 카메라, 개인 보호, 반려동물, 자전거, 오토바이, 자동차에 관한 기사와 자동 업데이트되는 헤드라인을 제공합니다. 포털도 새로고침 없이 스스로 업데이트됩니다.' },
        { h: '중요', p: '우리는 신분증 번호나 개인 데이터를 조회하지 않습니다. 주소만 사용하세요.' }
      ]
    },
    hi: {
      title: 'उपयोगकर्ता मार्गदर्शिका',
      steps: [
        { h: 'स्थान दर्ज करें', p: 'पिन कोड, पूरा पता, GPS निर्देशांक या दुनिया के किसी भी देश की सड़क का नाम दर्ज करें।' },
        { h: 'मानचित्र पर चुनें (वैकल्पिक)', p: 'मानचित्र बटन पर क्लिक करके ग्लोब पर सटीक बिंदु चुनें।' },
        { h: 'सुरक्षा स्कोर देखें', p: 'खुले डेटा से गणना की गई सुरक्षा रेटिंग, साथ ही घटनाओं का मानचित्र, स्थानीय समय क्षेत्र वाली विश्व घड़ी, और झंडों में चुने गए देश की खबरें।' },
        { h: 'सड़कें: टोल, रडार और सीमा', p: 'सड़क खोजने पर पोर्टल 8 किमी त्रिज्या में टोल, स्पीड रडार और कैमरे, तथा निकटतम सड़क की गति सीमा दिखाता है।' },
        { h: 'सड़क GPS', p: 'आवाज़ वाले नेविगेशन के साथ रूट बनाएं और आगे आने वाले कैमरों, रडार और टोल की स्वतः चेतावनी पाएं। रूट बनाने के बाद यह ऑफ़लाइन भी काम करता है: वॉयस नेविगेशन और मानचित्र आपके डिवाइस पर सहेजे जाते हैं।' },
        { h: 'नदियाँ और समुद्र: समुद्री चेतावनियाँ', p: 'पानी के पास होने पर पोर्टल नज़दीकी जलस्रोत, समुद्र की स्थिति (लहरें और तापमान) तथा नौसेना और नेविगेशन प्राधिकरणों के दिशा-निर्देश दिखाता है। यह सब PDF रिपोर्ट में भी आता है।' },
        { h: 'सुरक्षित ट्रैकिंग', p: 'मार्गदर्शन और सर्वोत्तम प्रथाओं के साथ जानें कि कारों, लोगों और पालतू जानवरों को कैसे सरल और सुरक्षित तरीके से ट्रैक करें।' },
        { h: 'ग्रामीण क्षेत्र', p: 'ग्रामीण क्षेत्र पेज पिन कोड से देहात के अपराध देखता है: जोखिम सूचकांक, मवेशी और मशीनरी की चोरी, खेतों, पुलिस चौकियों और ग्रामीण सड़कों का नक्शा, नगरपालिका आँकड़े, भूमि घुसपैठ अलर्ट और खेतों की सुरक्षा सलाह।' },
        { h: 'साझा करें या PDF डाउनलोड करें', p: 'WhatsApp, Telegram, ईमेल और सोशल नेटवर्क पर विश्लेषण भेजें, या सत्यापन QR कोड, कानूनी आधार और आधिकारिक सूचनाओं के साथ निःशुल्क PDF रिपोर्ट डाउनलोड करें।' },
        { h: 'सुरक्षित सैर', p: 'सुरक्षित सैर पेज पर शुरू करें दबाएं, WhatsApp पर लिंक भेजें, और एक जिम्मेदार व्यक्ति आपातकालीन बटन के साथ आपके मार्ग को वास्तविक समय में देखता है।' },
        { h: 'समाचार केंद्र और स्वतः अद्यतन', p: 'समाचार पेज कैमरों, व्यक्तिगत सुरक्षा, पालतू जानवरों, साइकिल, मोटरसाइकिल और कारों पर स्वतः अद्यतन होने वाले लेख और शीर्षक देता है। पोर्टल भी बिना रीलोड स्वयं अपडेट होता है।' },
        { h: 'महत्वपूर्ण', p: 'हम दस्तावेज़ नंबर या व्यक्तिगत डेटा की जांच नहीं करते। केवल पते का उपयोग करें।' }
      ]
    },
  };

  function renderManual(lang) {
    lang = MANUAL_I18N[lang] ? lang : 'pt';
    var data = MANUAL_I18N[lang];
    var title = document.getElementById('manual-title');
    var content = document.getElementById('manual-content');
    var select = document.getElementById('manual-lang');
    if (title) title.textContent = data.title;
    if (select) select.value = lang;
    if (!content) return;
    content.innerHTML = '';
    data.steps.forEach(function(step, idx) {
      var div = document.createElement('div');
      div.className = 'manual-step';
      div.innerHTML = '<div class="manual-step-num">' + (idx + 1) + '</div>' +
        '<div class="manual-step-text"><h3>' + escapeHtml(step.h) + '</h3><p>' + escapeHtml(step.p) + '</p></div>';
      content.appendChild(div);
    });
  }

  function escapeHtml(str) {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function manualLangFromFlag(flagLang) {
    var map = {
      'pt-BR': 'pt', 'en-US': 'en', 'es': 'es', 'fr': 'fr', 'de': 'de',
      'it': 'it', 'ja': 'ja', 'zh': 'zh', 'ar': 'ar', 'ru': 'ru', 'ko': 'ko', 'hi': 'hi'
    };
    return map[flagLang] || flagLang;
  }

  function bindManualEvents() {
    var select = document.getElementById('manual-lang');
    if (select) {
      select.addEventListener('change', function() { renderManual(select.value); });
    }

    // Quando o usuario clica em uma bandeira lateral
    var flags = document.querySelectorAll('.flags-column .flag-item');
    flags.forEach(function(flag) {
      flag.addEventListener('click', function() {
        var lang = flag.getAttribute('data-lang');
        renderManual(manualLangFromFlag(lang));
      });
    });

    // Quando o usuario clica na barra de idiomas mobile
    var mlbFlags = document.querySelectorAll('.mobile-lang-bar .mlb-flag');
    mlbFlags.forEach(function(flag) {
      flag.addEventListener('click', function() {
        var lang = flag.getAttribute('data-lang');
        renderManual(manualLangFromFlag(lang));
      });
    });
  }

  function initManual() {
    bindManualEvents();
    var select = document.getElementById('manual-lang');
    var initialLang = (window.PSG_LANG || 'pt').replace(/-BR|-US/g, '');
    if (select && MANUAL_I18N[select.value]) initialLang = select.value;
    renderManual(MANUAL_I18N[initialLang] ? initialLang : 'pt');
  }

  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', initManual); }
  else { initManual(); }
})();

// ============================================================
// LINK COMPARTILHADO â€” abre a analise direto pelo parametro ?q=
// (respeita o termo de uso: handleSearch valida antes de buscar)
// ============================================================
(function() {
  function openSharedQuery() {
    var q = '';
    try { q = new URLSearchParams(window.location.search).get('q') || ''; } catch (e) { return; }
    q = q.replace(/[<>"'`\\]/g, '').trim().slice(0, 160);
    if (!q) return;
    var input = document.getElementById('search-input');
    if (!input) return;
    input.value = q;
    setTimeout(function() { try { handleSearch(); } catch (e) {} }, 700);
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', openSharedQuery); }
  else { openSharedQuery(); }
})();

// ============================================================
// AUTO-UPDATE â€” o portal se atualiza sozinho quando ha nova versao
// Verifica a cada 10 minutos se o app.js mudou no servidor;
// se sim, recarrega preservando a ultima busca do usuario.
// ============================================================
(function() {
  var INTERVAL = 10 * 60 * 1000;
  var baseline = null;
  function check() {
    fetch('app.js?v=' + Date.now(), { cache: 'no-store' })
      .then(function(r) { return r.text(); })
      .then(function(txt) {
        var len = txt.length;
        if (baseline === null) { baseline = len; return; }
        if (len !== baseline) {
          var termo = '';
          try { termo = (document.getElementById('search-input') || {}).value || ''; } catch (e) {}
          if (!termo) { try { termo = new URLSearchParams(window.location.search).get('q') || ''; } catch (e) {} }
          if (termo) { window.location.search = '?q=' + encodeURIComponent(termo); }
          else { window.location.reload(); }
        }
      })
      .catch(function() {});
  }
  function start() { check(); setInterval(check, INTERVAL); }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', start); }
  else { start(); }
})();

// ============================================================
// GPS DE ESTRADAS — origem manual ou consentida, sem armazenamento
// ============================================================
(function() {
  var map, routeLayer, markers, positionMarker, watchId = null;
  var lastRoute = null, gpsPosition = null, soundOn = true, calculating = false;
  function el(id) { return document.getElementById(id); }
  function status(message, error) {
    var box = el('gps-status');
    box.textContent = message || '';
    box.className = 'gps-status' + (error ? ' error' : '');
    box.style.color = error ? '#fecaca' : '#a8c1e8';
  }
  function distance(m) { return m < 1000 ? Math.round(m) + ' m' : (m / 1000).toFixed(1).replace('.', ',') + ' km'; }
  function duration(s) { var min = Math.round(s / 60); return min < 60 ? min + ' min' : Math.floor(min / 60) + ' h ' + (min % 60) + ' min'; }
  function instruction(step) {
    var m = step.maneuver || {}, type = m.type || '', mod = m.modifier || '';
    var side = /left/.test(mod) ? 'à esquerda' : /right/.test(mod) ? 'à direita' : '';
    var names = { depart: 'Siga em frente', arrive: 'Você chegou ao destino', turn: 'Vire ' + side, continue: 'Continue', 'new name': 'Continue', merge: 'Entre na via', 'on ramp': 'Pegue o acesso', 'off ramp': 'Pegue a saída', fork: 'Mantenha-se ' + side, roundabout: 'Na rotatória, siga a saída indicada', rotary: 'Na rotatória, siga a saída indicada' };
    return (names[type] || 'Siga pela via') + (step.name ? ' — ' + step.name : '');
  }
  function showMap() {
    if (!window.L) { status('O mapa não pôde ser carregado. Recarregue a página e tente novamente.', true); return; }
    if (!map) {
      map = L.map('gps-map', { zoomControl: true }).setView([-23.5617, -46.6559], 12);
      var tiles = L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '&copy; OpenStreetMap' }).addTo(map);
      tiles.on('tileerror', function() { status('As ruas do mapa não carregaram. Verifique a internet e tente novamente; a rota e as instruções continuam disponíveis.', true); });
      routeLayer = L.layerGroup().addTo(map);
      markers = L.layerGroup().addTo(map);
    }
    setTimeout(function() { map.invalidateSize(); }, 100);
  }
  window.openGpsModal = function() {
    el('gps-overlay').classList.add('active');
    document.body.style.overflow = 'hidden';
    if (currentData && currentData.address && currentData.address.fullAddress && !el('gps-origin-input').value) el('gps-origin-input').value = currentData.address.fullAddress;
    showMap();
  };
  window.closeGpsModal = function() {
    window.gpsStopNav();
    el('gps-overlay').classList.remove('active');
    document.body.style.overflow = '';
  };
  window.gpsSetOrigin = function(mode) {
    el('gps-origin').value = mode;
    el('gps-origin-input').disabled = mode !== 'manual';
    el('gps-origin-current').style.display = mode === 'current' ? '' : 'none';
    if (mode === 'current') el('gps-origin-input').value = currentData && currentData.address ? currentData.address.fullAddress : '';
    if (mode === 'gps') {
      el('gps-origin-input').value = '';
      if (!navigator.geolocation) { status('Localização não disponível. Digite a origem manualmente.', true); window.gpsSetOrigin('manual'); return; }
      status('Aguardando sua autorização de localização...');
      navigator.geolocation.getCurrentPosition(function(pos) {
        gpsPosition = { lat: pos.coords.latitude, lng: pos.coords.longitude };
        el('gps-origin-input').value = 'Localização autorizada para esta rota';
        status('Localização obtida. Ela será usada somente nesta rota.');
      }, function() {
        status('Localização negada ou indisponível. Digite a origem manualmente.', true);
        window.gpsSetOrigin('manual');
        el('gps-origin-input').focus();
      }, { timeout: 12000, maximumAge: 60000, enableHighAccuracy: false });
    }
  };
  window.gpsCalculate = async function() {
    if (calculating) return;
    var mode = el('gps-origin').value, origin = el('gps-origin-input').value.trim(), dest = el('gps-dest-input').value.trim();
    if (mode === 'manual' && !origin) { status('Digite o endereço de origem.', true); el('gps-origin-input').focus(); return; }
    if (mode === 'current' && !currentData) { status('Faça uma consulta ou escolha "Digitar endereço" para informar a origem.', true); return; }
    if (mode === 'gps' && !gpsPosition) { status('Autorize a localização ou escolha "Digitar endereço".', true); return; }
    if (!dest) { status('Digite o destino.', true); el('gps-dest-input').focus(); return; }
    calculating = true;
    el('gps-calculate').disabled = true;
    status('Calculando a rota e reconhecendo os endereços...');
    el('gps-summary').classList.remove('show');
    el('gps-steps').style.display = 'none';
    var controller = new AbortController(), timer = setTimeout(function() { controller.abort(); }, 45000);
    try {
      var q = new URLSearchParams({ origem: origin, destino: dest });
      if (mode === 'current') { q.set('olat', currentData.lat); q.set('olng', currentData.lng); }
      if (mode === 'gps') { q.set('olat', gpsPosition.lat); q.set('olng', gpsPosition.lng); }
      var response = await fetch('/api/rota?' + q, { signal: controller.signal });
      var result = await response.json();
      if (!response.ok || !result.ok) throw new Error(result.error || 'Rota não encontrada.');
      lastRoute = result;
      showMap();
      if (!map) return;
      routeLayer.clearLayers(); markers.clearLayers();
      var line = L.polyline(result.coords, { color: '#2563eb', weight: 5 }).addTo(routeLayer);
      L.marker([result.origem.lat, result.origem.lng]).addTo(markers).bindPopup('Origem: ' + result.origem.fullAddress);
      L.marker([result.destino.lat, result.destino.lng]).addTo(markers).bindPopup('Destino: ' + result.destino.fullAddress);
      map.fitBounds(line.getBounds(), { padding: [25, 25] });
      el('gps-summary').textContent = distance(result.distance) + ' · ' + duration(result.duration) + ' — ' + result.origem.fullAddress + ' até ' + result.destino.fullAddress + '. Fonte: ' + result.fonte + '.';
      el('gps-summary').classList.add('show');
      var list = el('gps-steps-list'); list.innerHTML = '';
      result.steps.forEach(function(step) { var li = document.createElement('li'); li.textContent = instruction(step) + (step.distance ? ' (' + distance(step.distance) + ')' : ''); list.appendChild(li); });
      el('gps-steps').style.display = 'block';
      el('gps-nav-start').style.display = 'inline-block';
      status('Rota concluída. A posição do GPS não é armazenada pelo portal.');
    } catch (error) {
      status(error.name === 'AbortError' ? 'A rota demorou mais que o esperado. Tente novamente.' : error.message, true);
    } finally { clearTimeout(timer); calculating = false; el('gps-calculate').disabled = false; }
  };
  window.gpsStartNav = function() {
    if (!lastRoute) { status('Calcule uma rota primeiro.', true); return; }
    if (!navigator.geolocation) { status('Acompanhamento não disponível neste navegador. Use a rota e o passo a passo.', true); return; }
    window.gpsStopNav();
    status('Aguardando autorização para acompanhar esta rota...');
    watchId = navigator.geolocation.watchPosition(function(pos) {
      var point = [pos.coords.latitude, pos.coords.longitude];
      if (!positionMarker) positionMarker = L.marker(point).addTo(map).bindPopup('Sua posição atual');
      else positionMarker.setLatLng(point);
      if (soundOn && 'speechSynthesis' in window && lastRoute.steps[0]) speechSynthesis.speak(new SpeechSynthesisUtterance(instruction(lastRoute.steps[0])));
      status('Posição atualizada nesta sessão. Não salvamos seu trajeto.');
    }, function() { status('Não foi possível acompanhar sua posição. A rota e o passo a passo continuam disponíveis.', true); window.gpsStopNav(); }, { enableHighAccuracy: false, maximumAge: 15000, timeout: 15000 });
    el('gps-nav-start').style.display = 'none';
    el('gps-nav-stop').style.display = 'inline-block';
  };
  window.gpsStopNav = function() {
    if (watchId !== null && navigator.geolocation) navigator.geolocation.clearWatch(watchId);
    watchId = null;
    if (positionMarker) { map.removeLayer(positionMarker); positionMarker = null; }
    el('gps-nav-start').style.display = lastRoute ? 'inline-block' : 'none';
    el('gps-nav-stop').style.display = 'none';
    if ('speechSynthesis' in window) speechSynthesis.cancel();
  };
  window.gpsToggleSound = function() { soundOn = !soundOn; el('gps-sound').textContent = soundOn ? '🔊 Voz' : '🔇 Voz'; if (!soundOn && 'speechSynthesis' in window) speechSynthesis.cancel(); };
})();

// ============================================================
// SERVICE WORKER — GPS OFFLINE
// Salva o portal (shell) e os tiles do mapa para que a
// navegacao continue funcionando sem internet.
// ============================================================
(function() {
  if (!('serviceWorker' in navigator)) return;
  function regSw() {
    navigator.serviceWorker.register('/sw.js').catch(function(e) { /* offline fica indisponivel; site segue normal */ });
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', regSw); }
  else { regSw(); }
})();
