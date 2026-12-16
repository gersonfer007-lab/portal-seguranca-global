(function () {
  'use strict';
  var m = location.pathname.match(/\/verificar\/([^\/\?]+)/);
  var proto = '';
  if (m) {
    try { proto = decodeURIComponent(m[1]).trim().toUpperCase(); }
    catch (e) { proto = ''; }
  }
  document.getElementById('proto').textContent = proto || 'Protocolo n\u00e3o informado';
  if (!/^PSG-\d{4}-[A-F0-9]{12}$/.test(proto)) {
    document.getElementById('resultado').innerHTML =
      '<div class="status err"><div class="tit">&#10060; Protocolo inv&aacute;lido</div>' +
      'O formato do protocolo n&atilde;o &eacute; reconhecido. Use o endere&ccedil;o completo impresso no relat&oacute;rio. Exemplo de formato: PSG-2026-A1B2C3D4E5F6.';
    return;
  }
  function showStatus(ok, titulo, texto, fields) {
    var el = document.getElementById('resultado');
    var box = document.createElement('div');
    box.className = 'status ' + (ok ? 'ok' : 'err');
    var head = document.createElement('div');
    head.className = 'tit';
    head.textContent = titulo;
    box.appendChild(head);
    (fields || []).forEach(function (field) {
      if (!field || field.value === null || typeof field.value === 'undefined' || field.value === '') return;
      var row = document.createElement('div');
      row.className = 'row';
      var key = document.createElement('span');
      key.className = 'k';
      key.textContent = field.label;
      var value = document.createElement('span');
      value.className = 'v';
      value.textContent = field.value;
      row.appendChild(key);
      row.appendChild(value);
      box.appendChild(row);
    });
    if (texto) {
      var msg = document.createElement('p');
      msg.textContent = texto;
      box.appendChild(msg);
    }
    el.replaceChildren(box);
  }
  fetch('/api/relatorios/' + encodeURIComponent(proto), {
    cache: 'no-store',
    headers: { 'Accept': 'application/json' }
  }).then(function (r) {
    if (!r.ok) throw new Error('http_' + r.status);
    return r.json();
  }).then(function (j) {
    if (j && j.valido === true) {
      var dt = j.emissao ? new Date(j.emissao) : null;
      var dtStr = (dt && !isNaN(dt.getTime()))
        ? dt.toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' }) + ' (hor\u00e1rio de Bras\u00edlia)'
        : (j.emissao || 'N\u00e3o informado');
      var local = [j.cidade, j.estado, j.pais].filter(Boolean).join(' · ') || 'N\u00e3o informada';
      var indice = Number.isInteger(j.indice) && j.indice >= 0 && j.indice <= 100
        ? String(j.indice) + '/100'
        : 'N\u00e3o informado';
      showStatus(true, '✅ Protocolo válido', 'Confira se os dados correspondem ao PDF. O índice de contexto urbano representa recursos mapeados no entorno; não mede criminalidade.', [
        { label: 'Emitido em', value: dtStr },
        { label: 'Endereço consultado', value: j.endereco || 'N\u00e3o informado' },
        { label: 'Localidade', value: local },
        { label: 'Índice de contexto urbano', value: indice },
        { label: 'Situação', value: 'Relatório emitido pelo portal' }
      ]);
    } else {
      showStatus(false, '🔍 Protocolo não encontrado', 'Não há emissão registrada com este protocolo. Não confie no documento sem confirmar com o emissor.');
    }
  }).catch(function () {
    showStatus(false, '⚠️ Falha na consulta', 'Não foi possível consultar os registros agora. Verifique sua conexão e tente novamente em instantes.');
  });
})();
