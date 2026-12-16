const UA = 'PortalSegurancaGlobal/1.0 (https://portalsegurancaglobal.com.br)';
const CACHE_CURTO = new Map();
const CACHE_LONGO = new Map();

function texto(value, max = 500) {
  return String(value == null ? '' : value).trim().slice(0, max);
}

async function requisicao(url, timeout = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': UA, Accept: 'application/json, application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.5' },
    });
    if (!response.ok) throw new Error('Fonte externa respondeu HTTP ' + response.status);
    return response;
  } finally {
    clearTimeout(timer);
  }
}

function comCache(cache, key, ttl, operation) {
  const previous = cache.get(key);
  if (previous && Date.now() - previous.time < ttl) return Promise.resolve(previous.value);
  return operation().then(value => {
    cache.set(key, { time: Date.now(), value });
    if (cache.size > 300) cache.delete(cache.keys().next().value);
    return value;
  });
}

function enderecoOsm(item) {
  const a = item.address || {};
  const countryCode = String(a.country_code || '').toUpperCase();
  const city = a.city || a.town || a.village || a.municipality || a.county || a.state || '';
  const state = a.state || a.region || '';
  const country = a.country || ({ BR: 'Brasil', US: 'United States', PT: 'Portugal' }[countryCode] || '');
  const road = a.road || a.pedestrian || a.footway || a.street || '';
  const number = a.house_number || '';
  return {
    street: road, number, neighborhood: a.suburb || a.neighbourhood || a.quarter || '',
    city, cityNorm: city, state, stateCode: String(a['ISO3166-2-lvl4'] || '').split('-').pop(),
    postcode: a.postcode || '', country, countryCode,
    fullAddress: item.display_name || [road && [road, number].filter(Boolean).join(', '), city, state, country].filter(Boolean).join(', '),
    lat: Number(item.lat), lng: Number(item.lon),
    fonte: 'OpenStreetMap/Nominatim' + (item.viaCep ? ' + ViaCEP' : ''),
    coletadoEm: new Date().toISOString(),
  };
}

async function nominatim(q) {
  const url = 'https://nominatim.openstreetmap.org/search?format=jsonv2&addressdetails=1&limit=5&q=' + encodeURIComponent(q);
  const response = await requisicao(url);
  const data = await response.json();
  if (!Array.isArray(data) || !data.length) return [];
  return data.filter(item => Number.isFinite(Number(item.lat)) && Number.isFinite(Number(item.lon))).map(enderecoOsm);
}

async function photon(q) {
  const response = await requisicao('https://photon.komoot.io/api/?limit=5&q=' + encodeURIComponent(q), 10000);
  const data = await response.json();
  if (!data || !Array.isArray(data.features)) throw new Error('Resposta inválida do Photon.');
  return data.features.map(feature => {
    const p = feature.properties || {}, c = feature.geometry && feature.geometry.coordinates;
    if (!Array.isArray(c) || !Number.isFinite(Number(c[0])) || !Number.isFinite(Number(c[1]))) return null;
    const street = [p.street, p.housenumber].filter(Boolean).join(', ');
    const city = p.city || p.town || p.village || p.county || '';
    const fullAddress = [...new Set([p.name, street, p.district, city, p.state, p.country].filter(Boolean))].join(', ');
    return {
      street: p.street || '', number: p.housenumber || '', neighborhood: p.district || p.locality || '',
      city, cityNorm: city, state: p.state || '', stateCode: '', postcode: p.postcode || '',
      country: p.country || '', countryCode: String(p.countrycode || '').toUpperCase(), fullAddress,
      lat: Number(c[1]), lng: Number(c[0]), fonte: 'OpenStreetMap/Photon (Komoot)',
      coletadoEm: new Date().toISOString(), precisao: 'Local reconhecido pelo Photon a partir de dados OpenStreetMap.',
    };
  }).filter(Boolean);
}

async function buscarEndereco(query) {
  const q = texto(query, 180);
  if (q.length < 2 || /[<>]/.test(q)) throw Object.assign(new Error('Digite um endereço ou CEP válido.'), { status: 400 });
  return comCache(CACHE_CURTO, 'geo:' + q.toLowerCase(), 60 * 60 * 1000, async () => {
    const cep = q.match(/(?:^|\D)(\d{5})-?(\d{3})(?:\D|$)/);
    let viaCep = null;
    if (cep) {
      try {
        const response = await requisicao('https://viacep.com.br/ws/' + cep[1] + cep[2] + '/json/', 8000);
        const data = await response.json();
        if (data && !data.erro) viaCep = data;
        else if (/^\s*\d{5}-?\d{3}\s*$/.test(q)) throw Object.assign(new Error('CEP não encontrado. Confira os números e tente novamente.'), { status: 404 });
      } catch (error) {
        if (error.status) throw error;
        if (/^\s*\d{5}-?\d{3}\s*$/.test(q)) throw Object.assign(new Error('O serviço de CEP está indisponível. Tente novamente ou informe rua e cidade.'), { status: 503 });
      }
    }
    const consultas = viaCep
      ? [q, [viaCep.logradouro, (q.match(/,\s*(\d{1,6})\s*(?:,|$)/) || [])[1], viaCep.localidade, viaCep.uf, 'Brasil'].filter(Boolean).join(', '), [viaCep.logradouro, viaCep.localidade, viaCep.uf, 'Brasil'].filter(Boolean).join(', ')]
      : [q];
    if (!viaCep && cep) consultas.push(q.replace(/(?:^|\s),?\s*CEP\s*\d{5}-?\d{3}/i, '').replace(/\b\d{5}-?\d{3}\b/, '').trim());
    let results = [], geocodeError = null;
    for (const consulta of [...new Set(consultas.filter(Boolean))]) {
      try {
        results = await nominatim(consulta);
        if (results.length) break;
      } catch (error) { geocodeError = error; }
    }
    if (!results.length && geocodeError) results = await photon(q);
    if (!results.length) throw Object.assign(new Error('Endereço não encontrado. Confira o texto ou tente rua, número, cidade e estado.'), { status: 404 });
    if (viaCep) {
      const numero = (q.match(/,\s*(\d{1,6})\s*(?:,|$)/) || [])[1] || '';
      results = results.map(item => {
        const fullAddress = [
          [viaCep.logradouro || item.street, numero].filter(Boolean).join(', '),
          viaCep.bairro || item.neighborhood,
          [viaCep.localidade || item.city, viaCep.uf || item.stateCode].filter(Boolean).join(' - '),
          viaCep.cep,
          'Brasil',
        ].filter(Boolean).join(', ');
        return {
          ...item,
          street: viaCep.logradouro || item.street,
          number: numero,
          neighborhood: viaCep.bairro || item.neighborhood,
          city: viaCep.localidade || item.city,
          cityNorm: viaCep.localidade || item.city,
          state: viaCep.uf || item.state,
          stateCode: viaCep.uf || item.stateCode,
          postcode: viaCep.cep,
          country: 'Brasil', countryCode: 'BR', fullAddress, viaCep: true,
          precisao: 'Endereço e CEP fornecidos pelo ViaCEP; coordenadas aproximadas na via pelo OpenStreetMap.',
          fonte: 'ViaCEP + OpenStreetMap/Nominatim',
        };
      });
    }
    return results;
  });
}

async function reverter(lat, lng) {
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) {
    throw Object.assign(new Error('Coordenadas inválidas.'), { status: 400 });
  }
  return comCache(CACHE_CURTO, 'reverse:' + lat.toFixed(5) + ':' + lng.toFixed(5), 60 * 60 * 1000, async () => {
    const response = await requisicao('https://nominatim.openstreetmap.org/reverse?format=jsonv2&addressdetails=1&zoom=18&lat=' + lat + '&lon=' + lng);
    const data = await response.json();
    if (!data || data.error || !data.address) throw Object.assign(new Error('Não foi possível reconhecer este ponto. Tente outro local no mapa.'), { status: 404 });
    return enderecoOsm(data);
  });
}

function xmlDecode(value) {
  return String(value || '').replace(/^<!\[CDATA\[|\]\]>$/g, '').replace(/&(?:#(\d+)|#x([a-f\d]+)|amp|lt|gt|quot|apos);/gi, (_, dec, hex, entity) => {
    if (dec) return String.fromCodePoint(Number(dec));
    if (hex) return String.fromCodePoint(parseInt(hex, 16));
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[entity.toLowerCase()];
  }).trim();
}

function xmlTag(block, name) {
  const match = block.match(new RegExp('<' + name + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + name + '>', 'i'));
  return match ? xmlDecode(match[1]) : '';
}

async function lerNoticias(query, hl, gl, ceid) {
  const q = texto(query, 150) || 'segurança pública when:7d';
  const locale = texto(hl, 15) || 'pt-BR';
  const country = texto(gl, 5) || 'BR';
  const edition = texto(ceid, 20) || 'BR:pt-419';
  if (!/^[\w:-]+$/.test(locale + country + edition)) throw Object.assign(new Error('Edição de notícias inválida.'), { status: 400 });
  const key = ['news', q, locale, country, edition].join(':');
  return comCache(CACHE_CURTO, key, 15 * 60 * 1000, async () => {
    const params = new URLSearchParams({ q, hl: locale, gl: country, ceid: edition });
    try {
      const response = await requisicao('https://news.google.com/rss/search?' + params, 12000);
      const xml = await response.text();
      const items = (xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item>/gi) || []).map(block => ({
        title: xmlTag(block, 'title').replace(/\s+-\s+[^-]{1,150}$/, ''),
        link: xmlTag(block, 'link'), date: xmlTag(block, 'pubDate'), source: xmlTag(block, 'source'),
      })).filter(item => item.title && item.source && /^https:\/\//.test(item.link) && Number.isFinite(Date.parse(item.date))).slice(0, 60);
      if (!items.length) throw new Error('A fonte não retornou notícias com data e autoria identificadas.');
      return { ok: true, fonte: 'Google Notícias', itens: items, alternativa: false };
    } catch (error) {
      if (!/^(pt-BR|pt-PT)$/.test(locale)) throw error;
      const fallbackParams = new URLSearchParams({ hl: 'pt-BR', gl: 'BR', ceid: 'BR:pt-419' });
      const response = await requisicao('https://g1.globo.com/rss/g1/', 8000).catch(() => requisicao('https://news.google.com/rss?' + fallbackParams, 8000));
      const xml = await response.text();
      const items = (xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item>/gi) || []).map(block => ({
        title: xmlTag(block, 'title'), link: xmlTag(block, 'link'), date: xmlTag(block, 'pubDate'),
        source: xmlTag(block, 'source') || (/g1\.globo\.com/.test(response.url) ? 'G1' : 'Google Notícias'),
        label: 'Notícias gerais',
      })).filter(item => item.title && /^https:\/\//.test(item.link) && Number.isFinite(Date.parse(item.date))).slice(0, 30);
      if (!items.length) throw new Error('A fonte de notícias e a alternativa estão indisponíveis. Tente novamente.');
      return { ok: true, fonte: 'Notícias gerais — busca temática indisponível', itens: items, alternativa: true };
    }
  });
}

function distancia(lat1, lng1, lat2, lng2) {
  const rad = Math.PI / 180;
  const x = (lng2 - lng1) * rad * Math.cos((lat1 + lat2) * rad / 2);
  const y = (lat2 - lat1) * rad;
  return Math.round(Math.sqrt(x * x + y * y) * 6371 * 1000) / 1000;
}

async function overpass(query, timeout = 16000) {
  const endpoints = [
    'https://overpass.openstreetmap.fr/api/interpreter',
    'https://overpass-api.de/api/interpreter',
    'https://overpass.kumi.systems/api/interpreter',
  ];
  let lastError;
  for (const endpoint of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        signal: controller.signal,
        headers: { 'User-Agent': UA, Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'data=' + encodeURIComponent(query),
      });
      if (!response.ok) throw new Error('OpenStreetMap respondeu HTTP ' + response.status);
      const data = await response.json();
      if (!Array.isArray(data.elements)) throw new Error('Resposta inválida do OpenStreetMap.');
      return data.elements;
    } catch (error) {
      lastError = error;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('OpenStreetMap indisponível.');
}

async function rural(lat, lng) {
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) throw Object.assign(new Error('Coordenadas inválidas.'), { status: 400 });
  return comCache(CACHE_CURTO, 'rural:' + lat.toFixed(3) + ':' + lng.toFixed(3), 30 * 60 * 1000, async () => {
    const around = radius => '(around:' + radius + ',' + lat + ',' + lng + ')';
    const policeQuery = '[out:json][timeout:12];nwr' + around(30000) + '["amenity"="police"];out center tags 80;';
    const nearbyQuery = '[out:json][timeout:12];(' +
      'nwr' + around(6000) + '["landuse"~"farmland|farmyard"];' +
      'way' + around(6000) + '["highway"~"unclassified|track|residential|tertiary"]["name"];' +
      ');out center tags 120;';
    const results = await Promise.allSettled([overpass(policeQuery), overpass(nearbyQuery)]);
    const elements = results.flatMap(result => result.status === 'fulfilled' ? result.value : []);
    const points = elements.map(item => ({
      nome: texto(item.tags && (item.tags.name || item.tags.operator), 180),
      lat: Number(item.lat == null ? item.center && item.center.lat : item.lat),
      lng: Number(item.lon == null ? item.center && item.center.lon : item.lon),
      tags: item.tags || {},
    })).filter(item => Number.isFinite(item.lat) && Number.isFinite(item.lng));
    const list = filter => points.filter(filter).map(item => ({
      nome: item.nome, lat: item.lat, lng: item.lng, distKm: distancia(lat, lng, item.lat, item.lng),
    })).sort((a, b) => a.distKm - b.distKm).slice(0, 40);
    const unavailable = [];
    if (results[0].status === 'rejected') unavailable.push('pontos policiais');
    if (results[1].status === 'rejected') unavailable.push('fazendas e estradas vicinais');
    return {
      ok: true,
      fazendas: results[1].status === 'fulfilled' ? list(item => /farmland|farmyard/.test(item.tags.landuse || '')) : [],
      delegacias: results[0].status === 'fulfilled' ? list(item => item.tags.amenity === 'police').map(item => ({ ...item, nome: item.nome || 'Unidade policial — nome não informado no OSM' })) : [],
      vicinais: results[1].status === 'fulfilled' ? list(item => /^(unclassified|track|residential|tertiary)$/.test(item.tags.highway || '')) : [],
      estatisticas: null,
      indisponiveis: unavailable,
      fonte: 'OpenStreetMap', coletadoEm: new Date().toISOString(),
      aviso: 'Pontos e distâncias em linha reta a partir do OpenStreetMap. A ausência de registros não significa ausência de serviços ou ocorrências. Não há estatística criminal municipal disponível nesta consulta.' + (unavailable.length ? ' Consulta parcial: não foi possível obter ' + unavailable.join(' e ') + '. O mapa do local continua disponível; nenhum ponto ou distância foi estimado.' : ''),
    };
  });
}

async function rota(origem, destino, olat, olng) {
  const from = Number.isFinite(olat) && Number.isFinite(olng) ? reverter(olat, olng) : buscarEndereco(origem).then(items => items[0]);
  const [a, b] = await Promise.all([from, buscarEndereco(destino).then(items => items[0])]);
  const key = 'route:' + a.lat.toFixed(5) + ':' + a.lng.toFixed(5) + ':' + b.lat.toFixed(5) + ':' + b.lng.toFixed(5);
  const route = await comCache(CACHE_CURTO, key, 15 * 60 * 1000, async () => {
    const url = 'https://router.project-osrm.org/route/v1/driving/' + a.lng + ',' + a.lat + ';' + b.lng + ',' + b.lat + '?overview=full&geometries=geojson&steps=true';
    const data = await (await requisicao(url, 16000)).json();
    if (data.code !== 'Ok' || !data.routes || !data.routes[0]) throw Object.assign(new Error('Não foi encontrada uma rota entre esses locais.'), { status: 404 });
    const r = data.routes[0];
    return {
      coords: r.geometry.coordinates.map(point => [point[1], point[0]]),
      distance: r.distance, duration: r.duration,
      steps: (r.legs || []).flatMap(leg => leg.steps || []).map(step => ({ distance: step.distance, name: step.name || '', maneuver: step.maneuver || {} })),
    };
  });
  return { ok: true, ...route, origem: a, destino: b, fonte: 'OSRM / OpenStreetMap', coletadoEm: new Date().toISOString() };
}

module.exports = { buscarEndereco, reverter, lerNoticias, rural, rota, requisicao, comCache, CACHE_CURTO, CACHE_LONGO, texto };
