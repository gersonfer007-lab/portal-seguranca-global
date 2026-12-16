(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var topic = '', timer = null, generation = 0, mapa = null, marcador = null, ultimaPos = null;

  function limpar() {
    clearTimeout(timer); timer = null; generation++;
    topic = ''; ultimaPos = null;
    if (mapa) { try { mapa.remove(); } catch (e) {} }
    mapa = null; marcador = null;
    $('painel-monitor').style.display = 'none';
    $('card-sem-codigo').style.display = 'block';
    $('st-atualizado').textContent = '—';
    $('st-pontos').textContent = '0';
    $('st-conexao').textContent = 'Aguardando';
    $('sos-banner').style.display = 'none';
    $('stale-aviso').style.display = 'none';
  }

  function estado(texto, badge, classe) {
    $('estado-texto').textContent = texto;
    $('estado-badge').textContent = badge;
    $('estado-badge').className = 'estado-badge ' + classe;
  }

  function mapaPosicao(lat, lng) {
    if (!window.L) { $('st-conexao').textContent = 'Mapa indisponível'; return; }
    if (!mapa) {
      mapa = L.map('mapa').setView([lat, lng], 16);
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { attribution: '&copy; OpenStreetMap' }).addTo(mapa);
      marcador = L.marker([lat, lng]).addTo(mapa);
      setTimeout(function () { if (mapa) mapa.invalidateSize(); }, 0);
    }
    marcador.setLatLng([lat, lng]); mapa.panTo([lat, lng]);
  }

  function atualizar(data) {
    var lat = Number(data.lat), lng = Number(data.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) throw new Error('Posição inválida.');
    if (lat !== (ultimaPos && ultimaPos.lat) || lng !== (ultimaPos && ultimaPos.lng)) {
      $('st-pontos').textContent = String(Number($('st-pontos').textContent) + 1);
      mapaPosicao(lat, lng); ultimaPos = { lat: lat, lng: lng };
    }
    var ms = Date.parse(data.updated_at || data.updatedAt || '');
    $('st-atualizado').textContent = isNaN(ms) ? 'Não informado' : new Date(ms).toLocaleTimeString('pt-BR');
    $('st-conexao').textContent = 'Conectado';
    $('stale-aviso').style.display = !isNaN(ms) && Date.now() - ms > 120000 ? 'block' : 'none';
    estado('Posição compartilhada', 'Ativa', 'e-andando');
  }

  async function poll(id, ownGeneration) {
    if (ownGeneration !== generation || id !== topic) return;
    var controller = new AbortController(), timeout = setTimeout(function () { controller.abort(); }, 12000);
    try {
      var response = await fetch('/api/walk/' + encodeURIComponent(id), { signal: controller.signal, headers: { Accept: 'application/json' } });
      var data = await response.json();
      if (!response.ok) throw Object.assign(new Error(data.error || 'Não foi possível obter a caminhada.'), { status: response.status });
      if (ownGeneration !== generation || id !== topic) return;
      atualizar(data);
      timer = setTimeout(function () { poll(id, ownGeneration); }, 5000);
    } catch (error) {
      if (ownGeneration !== generation || id !== topic) return;
      if (error.status === 404 || error.status === 410) {
        estado('Caminhada encerrada ou expirada', 'Encerrada', 'e-aguardando');
        $('st-conexao').textContent = 'Encerrada';
        $('stale-aviso').style.display = 'none';
        return;
      }
      $('st-conexao').textContent = 'Reconectando';
      estado('Aguardando conexão com o servidor', 'Reconectando', 'e-aguardando');
      timer = setTimeout(function () { poll(id, ownGeneration); }, 7000);
    } finally { clearTimeout(timeout); }
  }

  function iniciar(id) {
    if (!/^[a-f0-9-]{36}$/.test(id)) {
      alert('Código inválido. Use o identificador recebido no link de acompanhamento.');
      return;
    }
    limpar();
    topic = id; generation++;
    $('card-sem-codigo').style.display = 'none';
    $('painel-monitor').style.display = 'block';
    $('st-pontos').textContent = '0';
    estado('Obtendo posição compartilhada', 'Conectando', 'e-aguardando');
    $('st-conexao').textContent = 'Conectando';
    poll(id, generation);
  }

  $('btn-abrir').addEventListener('click', function () { iniciar($('inp-codigo').value.trim()); });
  $('inp-codigo').addEventListener('keydown', function (e) { if (e.key === 'Enter') iniciar(this.value.trim()); });
  var hash = decodeURIComponent(location.hash.replace(/^#/, '')).trim();
  if (hash) iniciar(hash);
  window.addEventListener('hashchange', function () { iniciar(decodeURIComponent(location.hash.replace(/^#/, '')).trim()); });
})();
