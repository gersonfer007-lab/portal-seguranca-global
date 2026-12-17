
(function () {
  var editions = {
    br: { q: 'segurança pública when:7d', hl: 'pt-BR', gl: 'BR', ceid: 'BR:pt-419' },
    us: { q: 'public safety when:7d', hl: 'en-US', gl: 'US', ceid: 'US:en' },
    mx: { q: 'seguridad pública when:7d', hl: 'es-419', gl: 'MX', ceid: 'MX:es' },
    pt: { q: 'segurança pública when:7d', hl: 'pt-PT', gl: 'PT', ceid: 'PT:pt-150' },
    gb: { q: 'public safety when:7d', hl: 'en-GB', gl: 'GB', ceid: 'GB:en' }
  };
  var controller;
  var initialHash = window.location.hash;
  function load(code) {
    if (controller) controller.abort();
    controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, 22000);
    var status = document.getElementById('news-status'), grid = document.getElementById('news-grid');
    grid.innerHTML = ''; status.textContent = 'Carregando as últimas notícias...';
    var config = editions[code] || editions.br;
    var query = new URLSearchParams(config);
    fetch('/api/noticias?' + query, { signal: controller.signal }).then(function (response) {
      return response.json().then(function (body) { if (!response.ok || !body.ok) throw new Error(body.error); return body; });
    }).then(function (body) {
      status.textContent = body.alternativa ? 'A busca temática falhou. Exibindo notícias gerais identificadas, sem tratá-las como alerta de segurança.' : body.itens.length + ' notícias carregadas.';
      body.itens.slice(0, 18).forEach(function (item) {
        var link = document.createElement('a'); link.className = 'news'; link.href = item.link; link.target = '_blank'; link.rel = 'noopener noreferrer';
        var title = document.createElement('h3'); title.textContent = item.title;
        var date = document.createElement('span'); date.className = 'meta'; date.textContent = new Intl.DateTimeFormat(navigator.language, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(item.date));
        var source = document.createElement('span'); source.className = 'source'; source.textContent = 'Fonte: ' + item.source;
        link.append(title, date, source); grid.appendChild(link);
      });
    }).catch(function (error) {
      status.textContent = error.name === 'AbortError' ? 'A fonte de notícias demorou demais. Tente novamente.' : (error.message || 'Não foi possível carregar as notícias. Tente novamente.');
      var retry = document.createElement('button'); retry.type = 'button'; retry.textContent = 'Tentar novamente'; retry.onclick = function () { load(code); }; status.appendChild(document.createElement('br')); status.appendChild(retry);
    }).finally(function () {
      clearTimeout(timer);
      if (initialHash && window.location.hash === initialHash) {
        var target = document.getElementById(initialHash.slice(1));
        if (target && target.classList.contains('guide')) target.scrollIntoView({ behavior: 'instant', block: 'start' });
      }
      initialHash = '';
    });
  }
  document.querySelectorAll('[data-edition]').forEach(function (button) {
    button.addEventListener('click', function () {
      document.querySelectorAll('[data-edition]').forEach(function (other) { other.setAttribute('aria-pressed', String(other === button)); });
      load(button.dataset.edition);
    });
    button.querySelector('img').addEventListener('error', function () { button.textContent = button.getAttribute('aria-label'); });
  });
  load('br');
})();
