
(function () {
  var form = document.getElementById('form');
  var input = document.getElementById('email');
  var btn = document.getElementById('btn');
  var result = document.getElementById('result');

  // preenche automaticamente quando o link do e-mail traz ?email=...
  try {
    var q = new URLSearchParams(location.search).get('email');
    if (q && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) input.value = q;
  } catch (e) {}

  if (new URLSearchParams(location.search).get('enviado') === '1') {
    form.style.display = 'none';
    result.className = 'result ok';
    result.innerHTML = '<b>Pedido recebido!</b><br>O pedido de descadastro foi encaminhado. O endereço será removido da nossa lista em até 48 horas úteis.';
  }

  form.addEventListener('submit', function (event) {
    var email = input.value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      event.preventDefault();
      result.className = 'result err';
      result.innerHTML = '<b>E-mail inválido.</b> Verifique o endereço e tente novamente.';
      return;
    }

    // O envio segue pelo POST HTML nativo para o FormSubmit.
    // Assim não depende de fetch/CORS e o FormSubmit redireciona para _next.
    btn.disabled = true;
    btn.textContent = 'Enviando…';
  });
})();
