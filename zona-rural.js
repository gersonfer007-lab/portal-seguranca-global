
(function() {
  'use strict';
  var map = null, mapLayer = null, tileLayer = null;
  var tileGeneration = 0, mapStatusTimer = null;
  var tilesPending = 0, tilesFailed = 0, tilesLoaded = 0;
  var analysisRunning = false, newsRunning = false;
  var NEWS_QUERY = 'segurança rural OR abigeato OR furto de maquinário agrícola when:30d';
  var OSM_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors';

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function status(kind, message) {
    var el = $('rural-status');
    el.className = 'status-line ' + kind;
    el.textContent = message;
  }
  function setProgress(value, message, visible) {
    $('rural-progress-wrap').hidden = !visible;
    $('rural-progress').value = Math.max(0, Math.min(100, value));
    $('rural-progress-text').textContent = message;
  }
  function setMapStatus(kind, message) {
    var el = $('rural-map-status');
    el.className = 'map-status' + (kind ? ' ' + kind : '');
    el.textContent = message;
  }
  function finiteNumber(value) {
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') return null;
    var number = Number(value);
    return Number.isFinite(number) ? number : null;
  }
  function formatDistance(km) {
    if (!Number.isFinite(km) || km < 0) return 'Distância indisponível';
    return km < 1 ? Math.round(km * 1000) + ' m' : km.toFixed(1).replace('.', ',') + ' km';
  }
  function errorMessage(error, fallback) {
    return error && error.message ? error.message : fallback;
  }
  function dateInfo(value) {
    var date = value ? new Date(value) : null;
    var valid = date && !isNaN(date.getTime());
    return {
      valid: !!valid,
      text: valid ? date.toLocaleString('pt-BR') : 'Data não informada',
      iso: valid ? date.toISOString() : ''
    };
  }
  function normalizePoints(input, fallbackName) {
    if (!Array.isArray(input)) return [];
    return input.map(function(item) {
      if (!item || typeof item !== 'object') return null;
      var lat = finiteNumber(item.lat), lng = finiteNumber(item.lng), distance = finiteNumber(item.distKm);
      if (lat === null || lng === null || lat < -90 || lat > 90 || lng < -180 || lng > 180) return null;
      return {
        nome: String(item.nome || fallbackName),
        lat: lat,
        lng: lng,
        distKm: distance !== null && distance >= 0 ? distance : null
      };
    }).filter(function(item) { return !!item; }).sort(function(a, b) {
      var da = a.distKm === null ? Infinity : a.distKm;
      var db = b.distKm === null ? Infinity : b.distKm;
      return da - db;
    });
  }

  async function fetchJson(url, timeoutMs) {
    var controller = new AbortController();
    var timedOut = false;
    var timer = setTimeout(function() { timedOut = true; controller.abort(); }, timeoutMs || 20000);
    try {
      var response = await fetch(url, {
        headers: { 'Accept': 'application/json' },
        signal: controller.signal,
        cache: 'no-store'
      });
      var data;
      try {
        data = await response.json();
      } catch (parseError) {
        throw new Error('O servidor retornou uma resposta inválida (HTTP ' + response.status + ').');
      }
      if (!response.ok || !data || data.ok !== true) {
        var detail = data && typeof data.error === 'string' ? data.error : '';
        throw new Error(detail || 'Falha na consulta ao servidor (HTTP ' + response.status + ').');
      }
      return data;
    } catch (error) {
      if (timedOut || (error && error.name === 'AbortError')) {
        throw new Error('Tempo limite excedido ao consultar o servidor. Tente novamente.');
      }
      if (error instanceof TypeError) {
        throw new Error('Não foi possível conectar ao servidor. Verifique sua conexão e tente novamente.');
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  // ---------- GEOCODIFICACAO E CONSULTA VIA SERVIDOR ----------
  async function geocode(q) {
    var data = await fetchJson('/api/geo?q=' + encodeURIComponent(q), 20000);
    if (!Array.isArray(data.results) || !data.results.length) {
      throw new Error('Local não encontrado. Tente informar município e UF, por exemplo: Barretos, SP.');
    }
    var first = data.results[0] || {};
    var lat = finiteNumber(first.lat), lng = finiteNumber(first.lng);
    if (lat === null || lng === null || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      throw new Error('O servidor retornou coordenadas inválidas para este local.');
    }
    return {
      lat: lat,
      lng: lng,
      display_name: String(first.display_name || q),
      address: first.address && typeof first.address === 'object' ? first.address : {}
    };
  }

  async function ruralScan(lat, lng) {
    return fetchJson('/api/rural?lat=' + encodeURIComponent(lat) + '&lng=' + encodeURIComponent(lng), 45000);
  }

  // ---------- ANALISE ----------
  function locationName(g, fallback) {
    var city = String(g.address.city || fallback || 'Local consultado');
    var state = String(g.address.state || '');
    return state && city.indexOf(state) === -1 ? city + ', ' + state : city;
  }

  async function analyze() {
    if (analysisRunning) return;
    var q = ($('rural-input').value || '').trim();
    if (!q) {
      $('rural-result').style.display = 'none';
      setProgress(0, 'Aguardando consulta.', false);
      status('err', 'Digite um CEP, município ou região para consultar. Exemplo: Barretos, SP.');
      return;
    }

    analysisRunning = true;
    var btn = $('rural-btn');
    btn.disabled = true;
    btn.textContent = 'Consultando...';
    $('rural-input').setAttribute('aria-busy', 'true');
    $('rural-result').style.display = 'none';
    setProgress(10, 'Etapa 1 de 2: localizando ' + q + '...', true);
    status('info', 'Localizando a região pelo servidor...');

    try {
      var g = await geocode(q);
      var place = locationName(g, q);
      setProgress(45, 'Etapa 2 de 2: consultando pontos rurais para ' + place + '...', true);
      status('info', 'Local encontrado: ' + g.display_name + '. Consultando fazendas, pontos policiais e vicinais...');

      var data = await ruralScan(g.lat, g.lng);
      setProgress(85, 'Organizando listas, distâncias e mapa...', true);
      render(g, data, q);

      setProgress(100, 'Consulta concluída para ' + place + '.', true);
      status('ok', 'Consulta concluída para ' + place + '. As estatísticas criminais permanecem indisponíveis.');
      try { $('rural-result').scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (scrollError) {}
    } catch (error) {
      $('rural-result').style.display = 'none';
      setProgress(0, 'Consulta não concluída.', true);
      status('err', 'Não foi possível concluir a consulta: ' + errorMessage(error, 'erro inesperado. Tente novamente.'));
    } finally {
      analysisRunning = false;
      btn.disabled = false;
      btn.textContent = 'Consultar localidade';
      $('rural-input').removeAttribute('aria-busy');
    }
  }

  function stat(value, label) {
    return '<div class="stat"><div class="v">' + esc(value) + '</div><div class="l">' + esc(label) + '</div></div>';
  }

  function renderPointList(title, items, emptyMessage, kindLabel) {
    var html = '<h4>' + esc(title) + '</h4>';
    if (!items.length) return html + '<ul><li><span>' + esc(emptyMessage) + '</span></li></ul>';
    return html + '<ul>' + items.map(function(item) {
      return '<li><span>' + esc(item.nome) + '</span><span class="dist" aria-label="' + esc(kindLabel) + ': ' + esc(formatDistance(item.distKm)) + '">' + esc(formatDistance(item.distKm)) + '</span></li>';
    }).join('') + '</ul>';
  }

  function render(g, data, originalQuery) {
    if (!Array.isArray(data.fazendas) || !Array.isArray(data.delegacias) || !Array.isArray(data.vicinais)) {
      throw new Error('A resposta rural do servidor está incompleta. Nenhum resultado foi estimado.');
    }

    var farms = normalizePoints(data.fazendas, 'Fazenda ou sede rural sem nome no OSM');
    var police = normalizePoints(data.delegacias, 'Ponto policial sem nome no OSM');
    var tracks = normalizePoints(data.vicinais, 'Estrada vicinal sem nome no OSM');
    var place = locationName(g, originalQuery);
    var nearestPolice = police.length ? formatDistance(police[0].distKm) : 'Nenhum ponto retornado';

    $('rural-verdict-t').textContent = 'Resultado para ' + place;
    $('rural-verdict-d').textContent = g.display_name + '. Os cartões e listas apresentam somente pontos OpenStreetMap retornados pelo servidor; isso não é uma classificação de zona ou de segurança.';

    var statsText = data.estatisticas === null
      ? 'O servidor não forneceu estatísticas criminais para esta consulta. Nenhum índice de abigeato, furto de maquinário, conflitos fundiários ou risco rural foi calculado.'
      : 'Não há estatísticas criminais oficiais validadas para exibição. Nenhum índice ou classificação de risco foi calculado.';
    $('rural-unavailable').innerHTML = '<strong>Estatísticas criminais indisponíveis</strong>' + esc(statsText);

    $('rural-stats').innerHTML =
      stat(farms.length, 'Fazendas e sedes exibidas (OSM)') +
      stat(police.length, 'Pontos policiais exibidos (OSM)') +
      stat(tracks.length, 'Vicinais exibidas (OSM)') +
      stat(nearestPolice, 'Distância do primeiro ponto policial da lista');

    $('rural-lists').innerHTML =
      renderPointList('🚜 Fazendas e sedes (pontos OSM)', farms, 'Nenhuma fazenda ou sede foi retornada. Isso não comprova ausência no local.', 'Distância') +
      renderPointList('👮 Pontos policiais (OpenStreetMap)', police, 'Nenhum ponto policial foi retornado. A base OSM pode estar incompleta; isso não descreve a cobertura de atendimento.', 'Distância') +
      renderPointList('🛣️ Estradas vicinais (pontos OSM)', tracks, 'Nenhuma vicinal foi retornada. Isso não comprova ausência no local.', 'Distância');

    var collected = dateInfo(data.coletadoEm);
    var source = data.fonte ? String(data.fonte) : 'Fonte não informada';
    var foot = '<strong>Local:</strong> ' + esc(g.display_name) +
      '<br><strong>Fonte dos pontos:</strong> ' + esc(source) +
      '<br><strong>Coletado em:</strong> ' + esc(collected.text);
    if (data.aviso) foot += '<br><strong>Aviso da fonte:</strong> ' + esc(data.aviso);
    foot += '<br>As distâncias fornecidas pelo servidor são exibidas com a mesma formatação nos cartões, listas e marcadores; não representam tempo ou rota de deslocamento. Pontos policiais são apenas registros OSM e não formam uma lista completa de unidades ou cobertura.';
    $('rural-foot').innerHTML = foot;

    // O contêiner precisa estar visível antes da criação e da medição do mapa.
    $('rural-result').style.display = 'block';
    try {
      drawMap({ lat: g.lat, lng: g.lng, label: g.display_name }, farms, police, tracks);
    } catch (mapError) {
      setMapStatus('err', 'Não foi possível desenhar o mapa: ' + errorMessage(mapError, 'erro inesperado.') + ' As listas e distâncias continuam disponíveis.');
    }
  }

  function markerIcon(symbol) {
    return L.divIcon({ className: 'rural-marker', html: symbol, iconSize: [24, 24], iconAnchor: [12, 12], popupAnchor: [0, -12] });
  }

  function updateTileStatus(generation) {
    if (generation !== tileGeneration) return;
    if (tilesFailed > 0) {
      setMapStatus('err', tilesFailed + ' bloco(s) do OpenStreetMap falharam ao carregar' + (tilesPending ? '; outros blocos ainda estão carregando' : '') + '. As listas continuam disponíveis.');
    } else if (tilesPending > 0) {
      setMapStatus('', 'Carregando ' + tilesPending + ' bloco(s) do OpenStreetMap...');
    } else if (tilesLoaded > 0) {
      setMapStatus('ok', 'Mapa OpenStreetMap carregado. A atribuição é exibida no canto do mapa.');
    } else {
      setMapStatus('', 'Preparando os blocos do OpenStreetMap...');
    }
  }

  function drawMap(me, farms, police, tracks) {
    if (typeof L === 'undefined') {
      setMapStatus('err', 'A biblioteca Leaflet local não foi carregada. As listas e distâncias continuam disponíveis.');
      return;
    }

    if (!map) {
      map = L.map('rural-map', { zoomControl: true, attributionControl: true });
      mapLayer = L.layerGroup().addTo(map);
    } else {
      mapLayer.clearLayers();
    }

    if (mapStatusTimer) clearTimeout(mapStatusTimer);
    var generation = ++tileGeneration;
    tilesPending = 0;
    tilesFailed = 0;
    tilesLoaded = 0;
    setMapStatus('', 'Inicializando o mapa OpenStreetMap...');

    if (tileLayer) {
      tileLayer.off();
      if (map.hasLayer(tileLayer)) map.removeLayer(tileLayer);
    }
    tileLayer = L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19,
      attribution: OSM_ATTRIBUTION
    });
    tileLayer.on('tileloadstart', function() {
      if (generation !== tileGeneration) return;
      tilesPending++;
      updateTileStatus(generation);
    });
    tileLayer.on('tileload', function() {
      if (generation !== tileGeneration) return;
      tilesPending = Math.max(0, tilesPending - 1);
      tilesLoaded++;
      updateTileStatus(generation);
    });
    tileLayer.on('tileerror', function() {
      if (generation !== tileGeneration) return;
      tilesPending = Math.max(0, tilesPending - 1);
      tilesFailed++;
      updateTileStatus(generation);
    });
    tileLayer.on('load', function() { updateTileStatus(generation); });
    tileLayer.addTo(map);

    var bounds = L.latLngBounds([me.lat, me.lng], [me.lat, me.lng]);
    L.marker([me.lat, me.lng], { icon: markerIcon('📍'), title: 'Local consultado' }).addTo(mapLayer)
      .bindPopup('<strong>Local consultado</strong><br>' + esc(me.label));

    function addPoint(point, symbol, label) {
      L.marker([point.lat, point.lng], { icon: markerIcon(symbol), title: point.nome }).addTo(mapLayer)
        .bindPopup('<strong>' + esc(point.nome) + '</strong><br>' + esc(label) + ' — ' + esc(formatDistance(point.distKm)));
      bounds.extend([point.lat, point.lng]);
    }
    farms.forEach(function(point) { addPoint(point, '🚜', 'Fazenda ou sede rural'); });
    police.forEach(function(point) { addPoint(point, '👮', 'Ponto policial OSM'); });
    tracks.forEach(function(point) { addPoint(point, '🛣️', 'Estrada vicinal OSM'); });

    map.setView([me.lat, me.lng], 12);
    map.invalidateSize(false);
    if (farms.length + police.length + tracks.length > 0) {
      map.fitBounds(bounds, { padding: [28, 28], maxZoom: 13 });
    }
    map.whenReady(function() { map.invalidateSize(false); });
    setTimeout(function() { if (map && generation === tileGeneration) map.invalidateSize(false); }, 0);
    setTimeout(function() { if (map && generation === tileGeneration) map.invalidateSize(false); }, 250);

    mapStatusTimer = setTimeout(function() {
      if (generation === tileGeneration && tilesPending > 0) {
        setMapStatus(tilesFailed ? 'err' : '', 'O carregamento do mapa está demorando: ' + tilesPending + ' bloco(s) pendentes e ' + tilesFailed + ' falha(s). Verifique a conexão; as listas continuam disponíveis.');
      }
    }, 15000);
  }

  // ---------- NOTICIAS RURAIS ----------
  function safeHttpUrl(value) {
    if (!value) return '';
    try {
      var url = new URL(String(value));
      return url.protocol === 'http:' || url.protocol === 'https:' ? url.href : '';
    } catch (error) {
      return '';
    }
  }

  function newsItemHtml(item) {
    var content = '<span class="src">📰 ' + esc(item.source) + '</span>' +
      '<div class="tt">' + esc(item.title) + '</div>' +
      '<span class="dt"><time' + (item.date.valid ? ' datetime="' + esc(item.date.iso) + '"' : '') + '>' + esc(item.date.text) + '</time>' +
      (item.link ? ' · abre no site da fonte' : ' · link não informado') + '</span>';
    if (!item.link) return '<article class="news-item">' + content + '</article>';
    return '<a class="news-item" href="' + esc(item.link) + '" target="_blank" rel="noopener noreferrer">' + content + '</a>';
  }

  async function loadNews() {
    if (newsRunning) return;
    newsRunning = true;
    var box = $('rural-news');
    box.setAttribute('aria-busy', 'true');
    box.innerHTML = '<div class="news-item"><span class="src">Carregando</span><div class="tt">Buscando notícias rurais pelo servidor...</div></div>';

    try {
      var url = '/api/noticias?q=' + encodeURIComponent(NEWS_QUERY) + '&hl=pt-BR&gl=BR&ceid=BR:pt-419';
      var data = await fetchJson(url, 25000);
      if (!Array.isArray(data.itens)) throw new Error('O servidor retornou uma lista de notícias inválida.');

      var seen = Object.create(null), items = [];
      data.itens.forEach(function(item) {
        if (!item || !item.title) return;
        var link = safeHttpUrl(item.link);
        var title = String(item.title).trim();
        if (!title) return;
        var key = (link || title.toLowerCase()).slice(0, 500);
        if (seen[key]) return;
        seen[key] = true;
        items.push({
          title: title,
          link: link,
          source: String(item.source || '').trim() || 'Fonte não informada',
          date: dateInfo(item.date)
        });
      });
      items = items.slice(0, 12);

      if (!items.length) {
        box.innerHTML = '<div class="news-item"><span class="src">Notícias rurais</span><div class="tt">Nenhuma notícia foi retornada para esta consulta.</div><span class="dt">Nenhum conteúdo foi criado localmente.</span></div>';
        return;
      }
      box.innerHTML = data.alternativa ? '<div class="news-item"><span class="src">Notícias gerais</span><div class="tt">A busca temática rural falhou. Os itens abaixo são notícias gerais, com fonte e data; não são alertas rurais.</div></div>' : '';
      box.insertAdjacentHTML('beforeend', items.map(newsItemHtml).join(''));
    } catch (error) {
      box.innerHTML = '<div class="news-item"><span class="src">Notícias indisponíveis</span><div class="tt">Não foi possível carregar as notícias: ' + esc(errorMessage(error, 'erro inesperado.')) + '</div><span class="dt">Tente novamente mais tarde.</span></div>';
    } finally {
      newsRunning = false;
      box.setAttribute('aria-busy', 'false');
    }
  }

  // ---------- INIT ----------
  function init() {
    $('rural-btn').addEventListener('click', analyze);
    document.querySelectorAll('a.lnk[href="index.html"]').forEach(function(link) {
      link.addEventListener('click', function() { try { sessionStorage.setItem('psg_gps_auto', '1'); } catch (error) {} });
    });
    $('rural-input').addEventListener('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); analyze(); } });
    loadNews();
    setInterval(loadNews, 15 * 60 * 1000);
  }
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); }
  else { init(); }
})();
