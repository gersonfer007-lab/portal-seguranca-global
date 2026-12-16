
(function() {
  'use strict';
  var MAX_RESULTADOS = 40;

  // Normalizacao: minusculas + remover acentos (mantendo o mesmo numero de caracteres)
  function norm(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var d = s[i].normalize('NFD').replace(/[\u0300-\u036f]/g, '');
      out += (d.length ? d : s[i]).toLowerCase();
    }
    return out;
  }

  function esc(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Envolve ocorrencias (indice-based) com <mark>
  function highlight(texto, ranges) {
    var out = '', pos = 0;
    for (var i = 0; i < ranges.length; i++) {
      var a = ranges[i][0], b = ranges[i][1];
      if (a < pos) continue;
      out += esc(texto.slice(pos, a));
      out += '<mark>' + esc(texto.slice(a, b)) + '</mark>';
      pos = b;
    }
    out += esc(texto.slice(pos));
    return out;
  }

  function rangesDe(texto, nq) {
    var nt = norm(texto);
    var ranges = [], idx = 0;
    if (!nq) return ranges;
    while ((idx = nt.indexOf(nq, idx)) !== -1) {
      ranges.push([idx, idx + nq.length]);
      idx += nq.length;
    }
    return ranges;
  }

  // Parse da consulta
  function parseQuery(q) {
    var s = norm(q).replace(/^art(igo)?\.?\s*/, '');
    var adct = false;
    if (/^(adct|adct-|ato das disposicoes)\s*/.test(s)) { adct = true; s = s.replace(/^(adct|adct-|ato das disposicoes)\s*/, ''); }
    s = s.replace(/[^0-9a-z\-\s]/g, '').trim();
    var m = s.match(/^(\d+)(\s*-\s*([a-z]))?$/);
    if (m) {
      var num = m[1];
      if (m[3]) num += '-' + m[3].toUpperCase();
      return { tipo: 'num', num: num, adct: adct };
    }
    if (/^[a-z]/.test(s) && s.length >= 3) return { tipo: 'txt', txt: s, adct: adct };
    return { tipo: 'num', num: s, adct: adct };
  }

  var porTipo = function(a) { return a.t; };

  function artigosDe(adct) {
    return CF88_ARTIGOS.filter(function(a) { return adct ? a.t === 'adct' : (a.t === 'cf' || a.n === 'pre'); });
  }

  function cardArtigo(a, nq) {
    var ranges = nq ? rangesDe(a.x, nq).slice(0, 30) : [];
    var corpo = ranges.length ? highlight(a.x, ranges) : esc(a.x);
    var revogado = /^\(Revogado/.test(a.x) ? ' revogado' : '';
    var wa = 'https://wa.me/?text=' + encodeURIComponent(a.s + ' da Constituição Federal de 1988:\n\n' + a.x.slice(0, 1200) + '\n\nFonte: Portal Segurança Global — portalsegurancaglobal.com.br');
    return '<div class="art-card" id="art-' + esc(a.t) + '-' + esc(a.n) + '">' +
      '<div class="art-head">' +
      '<div><div class="art-num">' + esc(a.s) + (a.t === 'adct' ? '<span class="adct-tag">ADCT</span>' : '') + '</div>' +
      '<div class="art-ctx">' + esc(a.c || 'Preâmbulo') + '</div></div>' +
      '<div class="art-actions">' +
      '<button class="mini-btn" type="button">Copiar</button>' +
      '<a class="mini-btn" href="' + wa + '" target="_blank" rel="noopener">WhatsApp</a>' +
      '</div></div>' +
      '<div class="art-body' + revogado + '">' + corpo + '</div>' +
      '<div class="art-dados" style="display:none">' + esc(a.x) + '</div>' +
      '</div>';
  }

  window.cfCopiar = function(btn) {
    var dados = btn.closest('.art-card').querySelector('.art-dados').textContent;
    var num = btn.closest('.art-card').querySelector('.art-num').textContent.trim();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(num + ' — Constituição Federal de 1988\n\n' + dados).then(function() {
        btn.textContent = 'Copiado!';
        setTimeout(function() { btn.textContent = 'Copiar'; }, 1800);
      });
    } else {
      var t = document.createElement('textarea');
      t.value = num + ' — Constituição Federal de 1988\n\n' + dados;
      document.body.appendChild(t); t.select();
      try { document.execCommand('copy'); btn.textContent = 'Copiado!'; setTimeout(function() { btn.textContent = 'Copiar'; }, 1800); } catch (e) {}
      t.remove();
    }
  };

  window.cfBuscar = function() {
    var q = document.getElementById('cf-input').value.trim();
    var res = document.getElementById('cf-results');
    var count = document.getElementById('cf-count');
    count.style.display = 'none';
    if (!q) {
      res.innerHTML = '<div class="vazio">Digite um número de artigo ou uma palavra para começar.<br>Exemplos: <b>5</b> (direitos individuais), <b>144</b> (segurança pública), <b>liberdade</b>, <b>propriedade</b>.</div>';
      return;
    }
    var p = parseQuery(q);
    if (p.tipo === 'num' && p.num) {
      var exato = CF88_ARTIGOS.filter(function(a) { return a.n.toUpperCase() === p.num.toUpperCase() && (p.adct ? a.t === 'adct' : a.t === 'cf'); });
      if (exato.length) {
        count.textContent = exato.length + ' artigo' + (exato.length > 1 ? 's' : '') + ' encontrado' + (exato.length > 1 ? 's' : '');
        count.style.display = 'block';
        res.innerHTML = exato.map(function(a) { return cardArtigo(a, null); }).join('');
        return;
      }
      // Nao achou por numero: tenta texto com o numero (ex.: "144, VIII")
    }
    if (p.tipo === 'num' && !p.num) {
      res.innerHTML = '<div class="vazio">Não entendi a consulta. Tente o número do artigo (ex.: <b>5</b>) ou uma palavra (ex.: <b>segurança</b>).</div>';
      return;
    }
    // Busca textual
    var nq = norm(p.tipo === 'txt' ? p.txt : p.num);
    var base = artigosDe(false).concat(artigosDe(true));
    var achados = [];
    for (var i = 0; i < base.length; i++) {
      var a = base[i];
      var hay = norm(a.s + ' ' + a.c + ' ' + a.x);
      if (hay.indexOf(nq) !== -1) achados.push(a);
    }
    if (!achados.length) {
      count.style.display = 'block';
      count.textContent = 'Nenhum artigo encontrado para "' + q + '"';
      res.innerHTML = '<div class="vazio">Nenhum artigo encontrado. Tente outra palavra (ex.: segurança, liberdade, trabalho, família, imposto).</div>';
      return;
    }
    var total = achados.length;
    var mostrados = achados.slice(0, MAX_RESULTADOS);
    count.textContent = total + ' artigo' + (total > 1 ? 's' : '') + ' encontrado' + (total > 1 ? 's' : '') + (total > MAX_RESULTADOS ? ' — mostrando os ' + MAX_RESULTADOS + ' primeiros' : '');
    count.style.display = 'block';
    res.innerHTML = mostrados.map(function(a) { return cardArtigo(a, nq); }).join('');
  };

  // Busca instantanea (debounce)
  var tId = null;
  document.getElementById('cf-input').addEventListener('input', function() {
    clearTimeout(tId);
    tId = setTimeout(window.cfBuscar, 160);
  });
  document.getElementById('cf-input').addEventListener('keydown', function(e) {
    if (e.key === 'Enter') { clearTimeout(tId); window.cfBuscar(); }
  });

  document.getElementById('cf-results').addEventListener('click', function(e) {
    var button = e.target.closest('.mini-btn');
    if (button && button.tagName === 'BUTTON') window.cfCopiar(button);
  });
  document.getElementById('cf-chips').addEventListener('click', function(e) {
    var chip = e.target.closest('.chip[data-query]');
    if (chip) window.cfChip(chip.getAttribute('data-query'));
  });
  document.getElementById('cf-btn').addEventListener('click', function() { window.cfBuscar(); });

  // Chips de acesso rapido
  var CHIPS = [
    ['5', 'Art. 5º — Direitos e Garantias'],
    ['6', 'Art. 6º — Direitos Sociais'],
    ['144', 'Art. 144 — Segurança Pública'],
    ['225', 'Art. 225 — Meio Ambiente'],
    ['37', 'Art. 37 — Administração Pública'],
    ['170', 'Art. 170 — Ordem Econômica'],
    ['205', 'Art. 205 — Educação'],
    ['1', 'Art. 1º — Fundamentos'],
    ['ADCT 60', 'ADCT 60 — Educação']
  ];
  document.getElementById('cf-chips').innerHTML = CHIPS.map(function(c) {
    return '<button class="chip" type="button" data-query="' + esc(c[0]) + '">' + c[1] + '</button>';
  }).join('');
  window.cfChip = function(q) {
    document.getElementById('cf-input').value = q;
    window.cfBuscar();
    window.scrollTo({ top: document.getElementById('cf-results').offsetTop - 120, behavior: 'smooth' });
  };

  // Consulta via URL (?q=144, links da home e de outros sites)
  try {
    var qs = new URLSearchParams(location.search).get('q');
    if (qs) {
      document.getElementById('cf-input').value = qs;
      window.cfBuscar();
      setTimeout(function() {
        var r = document.getElementById('cf-results');
        if (r) window.scrollTo({ top: r.offsetTop - 120, behavior: 'smooth' });
      }, 250);
    }
  } catch (e) {}

  // Estado inicial
  window.cfBuscar();
})();
