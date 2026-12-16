
var qp = new URLSearchParams(window.location.search);
var intent = qp.get('intent');
if (intent === 'consulta') {
  document.getElementById('subtitulo').textContent = 'Crie sua conta grátis ou entre para fazer consultas gratuitas.';
  mostrarAba('criar');
  setTimeout(function () { document.getElementById('email-c').focus(); }, 60);
}
function mostrarAba(qual) {
  document.getElementById('aba-entrar').classList.toggle('ativa', qual === 'entrar');
  document.getElementById('aba-criar').classList.toggle('ativa', qual === 'criar');
  document.getElementById('form-entrar').style.display = qual === 'entrar' ? 'block' : 'none';
  document.getElementById('form-criar').style.display = qual === 'criar' ? 'block' : 'none';
  document.getElementById('msg').className = 'msg';
  document.title = (qual === 'criar' ? 'Criar conta' : 'Entrar') + ' — Portal Segurança Global';
  var alvo = qual === 'criar' ? 'email-c' : 'email-e';
  setTimeout(function () { var e = document.getElementById(alvo); if (e) e.focus(); }, 60);
}
function mostrarMsg(texto, ok) {
  var m = document.getElementById('msg');
  m.textContent = texto;
  m.className = 'msg ' + (ok === 'aguarde' ? 'aguarde' : (ok ? 'ok' : 'erro'));
}
function fetchComTimeout(url, opcoes, ms) {
  var ctrl = new AbortController();
  opcoes.signal = ctrl.signal;
  var t = setTimeout(function () { ctrl.abort(); }, ms || 90000);
  return fetch(url, opcoes).finally(function () { clearTimeout(t); });
}
function avisoDemora() {
  // Servidor gratuito "dorme": avisa que a 1a conexao pode demorar
  return setTimeout(function () {
    mostrarMsg('Conectando ao servidor... na primeira vez ele pode levar ate 1 minuto para acordar. Aguarde.', 'aguarde');
  }, 4000);
}
function desabilitar(bots, estado) {
  ['btn-entrar', 'btn-criar'].forEach(function (id) {
    var b = document.getElementById(id);
    if (b) b.disabled = estado;
  });
}
async function entrar(ev) {
  ev.preventDefault();
  desabilitar(true, true);
  mostrarMsg('Entrando...', 'aguarde');
  var demora = avisoDemora();
  try {
    var r = await fetchComTimeout('/api/auth/login', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: document.getElementById('email-e').value, senha: document.getElementById('senha-e').value })
    });
    var j = await r.json();
    if (r.ok) { clearTimeout(demora); mostrarMsg('Tudo certo! Redirecionando...', true); finalizar(); return false; }
    mostrarMsg(j.error || 'Não foi possível entrar.', false);
  } catch (e) {
    mostrarMsg(e.name === 'AbortError' ? 'O servidor demorou demais para responder. Tente de novo.' : 'Erro de conexão. Verifique sua internet e tente de novo.', false);
  }
  clearTimeout(demora);
  desabilitar(true, false);
  return false;
}
async function criar(ev) {
  ev.preventDefault();
  var s1 = document.getElementById('senha-c').value, s2 = document.getElementById('senha-c2').value;
  if (s1 !== s2) { mostrarMsg('As senhas não conferem.', false); return false; }
  desabilitar(true, true);
  mostrarMsg('Criando sua conta...', 'aguarde');
  var demora = avisoDemora();
  try {
    var r = await fetchComTimeout('/api/auth/registrar', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: document.getElementById('email-c').value, senha: s1 })
    });
    var j = await r.json();
    if (r.ok) { clearTimeout(demora); mostrarMsg('Conta criada! Redirecionando...', true); finalizar(); return false; }
    mostrarMsg(j.error || 'Não foi possível criar a conta.', false);
  } catch (e) {
    mostrarMsg(e.name === 'AbortError' ? 'O servidor demorou demais para responder. Tente de novo.' : 'Erro de conexão. Verifique sua internet e tente de novo.', false);
  }
  clearTimeout(demora);
  desabilitar(true, false);
  return false;
}
function finalizar() {
  if (intent === 'consulta') { window.location.href = '/?retomar=consulta'; return; }
  window.location.href = '/';
}
// Ja logado? Vai direto
fetch('/api/auth/eu', { credentials: 'same-origin' })
  .then(function (r) { return r.json(); })
  .then(function (j) { if (j && j.logado) finalizar(); })
  .catch(function () {});

document.addEventListener('click', function (ev) {
  var aba = ev.target && ev.target.closest ? ev.target.closest('[data-auth-tab]') : null;
  if (!aba) return;
  ev.preventDefault();
  mostrarAba(aba.getAttribute('data-auth-tab'));
});
document.getElementById('form-entrar').addEventListener('submit', entrar);
document.getElementById('form-criar').addEventListener('submit', criar);
