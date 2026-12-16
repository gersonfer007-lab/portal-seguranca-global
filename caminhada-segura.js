
(function(){
  'use strict';

  var POLL_NORMAL=10000, POLL_ERRO=5000, POLL_MAX=60000;
  var estado='idle', walkId=null, watchId=null, inicioTs=null, envios=0;
  var ultimaPos=null, timerRelogio=null, wakeLock=null;
  var createController=null, deleteController=null, enviosPendentes=[];
  var mapaCaminhada=novoEstadoMapa('mapa','mapa-aviso','mapa-link');
  var monitor={
    id:null, ativo:false, timer:null, controller:null, falhas:0, geracao:0,
    mapa:novoEstadoMapa('mapa-monitor','mapa-monitor-aviso','mapa-monitor-link'),
    chaves:Object.create(null), ultimoTs:null
  };

  function $(id){ return document.getElementById(id); }

  function novoEstadoMapa(elemento,aviso,link){
    return {elemento:elemento,aviso:aviso,link:link,instancia:null,tiles:null,linha:null,marcador:null,rota:[]};
  }

  function numeroValido(v){
    return v!==null && typeof v!=='undefined' && v!=='' && isFinite(Number(v));
  }

  function extrairPosicao(dados){
    if (!dados) return null;
    var p=dados.position||dados.pos||dados.currentPosition||dados.location||dados;
    if (!p) return null;
    var lat=p.lat, lng=p.lng;
    if (!numeroValido(lat)) lat=p.latitude;
    if (!numeroValido(lng)) lng=p.lon;
    if (!numeroValido(lng)) lng=p.longitude;
    if (p.coordinates && p.coordinates.length>=2) {
      if (!numeroValido(lng)) lng=p.coordinates[0];
      if (!numeroValido(lat)) lat=p.coordinates[1];
    }
    if (!numeroValido(lat) || !numeroValido(lng)) return null;
    lat=Number(lat); lng=Number(lng);
    if (lat<-90 || lat>90 || lng<-180 || lng>180) return null;
    return {lat:lat,lng:lng,fonte:p};
  }

  function timestampValido(v){
    if (v===null || typeof v==='undefined' || v==='') return null;
    var n=typeof v==='number'?v:NaN;
    if (typeof v==='string' && /^\d+(\.\d+)?$/.test(v)) n=Number(v);
    if (isFinite(n)) {
      if (n>0 && n<100000000000) n*=1000;
      var nd=new Date(n);
      return isNaN(nd.getTime())?null:nd.getTime();
    }
    var ms=Date.parse(v);
    return isNaN(ms)?null:ms;
  }

  function primeiraData(obj,nomes){
    if (!obj) return null;
    for (var i=0;i<nomes.length;i++) {
      var ts=timestampValido(obj[nomes[i]]);
      if (ts!==null) return ts;
    }
    return null;
  }

  function dataResposta(dados){
    var p=extrairPosicao(dados);
    var ts=primeiraData(p&&p.fonte,['updatedAt','updated_at','timestamp','recordedAt','createdAt','time','t']);
    if (ts!==null) return ts;
    return primeiraData(dados,['updatedAt','updated_at','lastPositionAt','lastUpdate','timestamp','recordedAt','createdAt','startedAt','time','t']);
  }

  function formatarData(ts){
    return ts===null?'Não informado pelo servidor':new Date(ts).toLocaleString('pt-BR');
  }

  function idResposta(dados){
    var candidatos=[dados&&dados.id,dados&&dados.walkId,dados&&dados.sessionId,dados&&dados.walk&&dados.walk.id,dados&&dados.session&&dados.session.id];
    for (var i=0;i<candidatos.length;i++) {
      if (candidatos[i]!==null && typeof candidatos[i]!=='undefined' && String(candidatos[i]).trim()) return String(candidatos[i]).trim();
    }
    return null;
  }

  function requisicaoJson(url,opcoes,controller){
    opcoes=opcoes||{};
    opcoes.credentials='same-origin';
    opcoes.headers=opcoes.headers||{};
    opcoes.headers.Accept='application/json';
    if (controller) opcoes.signal=controller.signal;
    if (opcoes.body && typeof opcoes.body!=='string') {
      opcoes.headers['Content-Type']='application/json';
      opcoes.body=JSON.stringify(opcoes.body);
    }
    return fetch(url,opcoes).then(function(res){
      return res.text().then(function(texto){
        var dados={};
        if (texto) {
          try { dados=JSON.parse(texto); }
          catch(e) {
            var erroJson=new Error('Resposta inválida do servidor.');
            erroJson.status=res.status;
            throw erroJson;
          }
        }
        if (!res.ok) {
          var erro=new Error('Falha HTTP '+res.status+'.');
          erro.status=res.status;
          erro.dados=dados;
          throw erro;
        }
        return dados;
      });
    });
  }

  function novoController(){
    return window.AbortController?new AbortController():null;
  }

  function foiAbortado(erro){
    return erro && erro.name==='AbortError';
  }

  function mostrarErroInicio(mensagem){
    $('erro-inicio-texto').textContent=mensagem;
    $('erro-inicio').hidden=false;
  }

  function limparErroInicio(){
    $('erro-inicio').hidden=true;
    $('erro-inicio-texto').textContent='';
  }

  function mostrarErroAtivo(mensagem){
    $('erro-ativo-texto').textContent=mensagem;
    $('erro-ativo').hidden=false;
  }

  function limparErroAtivo(){
    $('erro-ativo').hidden=true;
    $('erro-ativo-texto').textContent='';
  }

  function mensagemErroGeo(erro,inicial){
    var mensagem;
    if (erro && erro.code===1) mensagem='Você recusou a permissão de localização. Para usar o GPS, autorize o acesso nas configurações do navegador e tente novamente.';
    else if (erro && erro.code===2) mensagem='A posição está indisponível. Verifique se a localização do aparelho está ativada e tente novamente em um local com melhor sinal.';
    else if (erro && erro.code===3) mensagem='O tempo para obter a posição esgotou. Tente novamente em um local com melhor sinal.';
    else mensagem='Não foi possível obter sua localização. Verifique a permissão e o sinal do aparelho.';
    if (inicial) mensagem+=' Nenhuma caminhada foi criada.';
    return mensagem+' Se não quiser ou não puder usar o GPS, utilize a alternativa manual de consulta de endereço.';
  }

  function linkOsm(lat,lng){
    return 'https://www.openstreetmap.org/?mlat='+encodeURIComponent(lat)+'&mlon='+encodeURIComponent(lng)+'#map=16/'+encodeURIComponent(lat)+'/'+encodeURIComponent(lng);
  }

  function avisoMapa(m,mensagem){
    $(m.aviso).textContent=mensagem;
    $(m.aviso).hidden=false;
  }

  function atualizarMapa(m,lat,lng){
    $(m.link).href=linkOsm(lat,lng);
    m.rota.push([lat,lng]);
    if (!window.L) {
      avisoMapa(m,'A biblioteca do mapa não carregou. A posição continua disponível pelo link do OpenStreetMap.');
      return;
    }
    try {
      if (!m.instancia) {
        m.instancia=L.map(m.elemento,{zoomControl:true}).setView([lat,lng],16);
        m.tiles=L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',{
          maxZoom:19,
          attribution:'&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
        });
        m.tiles.on('tileerror',function(){
          avisoMapa(m,'Não foi possível carregar alguns blocos do mapa. Verifique sua conexão; o marcador e o link do OpenStreetMap continuam disponíveis.');
        });
        m.tiles.addTo(m.instancia);
        m.linha=L.polyline([],{color:'#3b82f6',weight:4,opacity:.8}).addTo(m.instancia);
        m.marcador=L.marker([lat,lng]).addTo(m.instancia);
        setTimeout(function(){ if (m.instancia) m.instancia.invalidateSize(); },0);
      }
      m.marcador.setLatLng([lat,lng]);
      m.linha.setLatLngs(m.rota);
      m.instancia.panTo([lat,lng]);
    } catch(e) {
      avisoMapa(m,'O mapa não pôde ser exibido neste navegador. Use o link do OpenStreetMap para abrir a posição.');
    }
  }

  function limparMapa(m){
    if (m.instancia) {
      try { m.instancia.remove(); } catch(e){}
    }
    m.instancia=null; m.tiles=null; m.linha=null; m.marcador=null; m.rota=[];
    $(m.link).href='https://www.openstreetmap.org/';
    $(m.aviso).hidden=true;
    $(m.aviso).textContent='';
  }

  function linkAcompanhamento(id){
    var url=new URL('caminhada-segura.html',window.location.href);
    url.search='?acompanhar='+encodeURIComponent(id);
    url.hash='';
    return url.href;
  }

  function atualizarRelogio(){
    if (!inicioTs) return;
    var s=Math.max(0,Math.floor((Date.now()-inicioTs)/1000));
    var mm=String(Math.floor(s/60)).padStart(2,'0'), ss=String(s%60).padStart(2,'0');
    $('st-tempo').textContent=mm+':'+ss;
  }

  function prepararSos(){
    if (!ultimaPos) {
      $('sos-posicao').textContent='Não há uma posição disponível para incluir na mensagem.';
      $('btn-sos-whats').href='https://wa.me/?text='+encodeURIComponent('Preciso de ajuda. Não consegui obter minha localização. Se possível, entre em contato comigo. Em uma emergência no Brasil, ligue 190 ou 192.');
      return;
    }
    var ts=timestampValido(ultimaPos.timestamp);
    var quando=ts===null?'horário não informado pelo GPS':formatarData(ts);
    var url=linkOsm(ultimaPos.lat,ultimaPos.lng);
    $('sos-posicao').textContent='Última posição conhecida: '+ultimaPos.lat+', '+ultimaPos.lng+' ('+quando+'). A mensagem somente será enviada se você confirmar no WhatsApp.';
    $('btn-sos-whats').href='https://wa.me/?text='+encodeURIComponent('Preciso de ajuda. Minha última localização conhecida ('+quando+'): '+url+'. Se não conseguir falar comigo, procure ajuda. Em uma emergência no Brasil, ligue 190 ou 192.');
  }

  function abrirSos(){
    prepararSos();
    var modal=$('modal-sos');
    if (typeof modal.showModal==='function') {
      try { if (!modal.open) modal.showModal(); }
      catch(e) { modal.setAttribute('open',''); }
    } else modal.setAttribute('open','');
  }

  function fecharSos(){
    var modal=$('modal-sos');
    if (typeof modal.close==='function' && modal.open) {
      try { modal.close(); return; } catch(e){}
    }
    modal.removeAttribute('open');
  }

  function removerPendente(controller){
    var i=enviosPendentes.indexOf(controller);
    if (i>=0) enviosPendentes.splice(i,1);
  }

  function aoReceberPos(pos){
    if (estado!=='active' || !walkId) return;
    var p=extrairPosicao(pos&&pos.coords);
    if (!p) {
      $('st-status').textContent='Falha GPS';
      mostrarErroAtivo('O GPS retornou coordenadas inválidas. Nenhum dado inválido foi enviado.');
      return;
    }
    ultimaPos={lat:p.lat,lng:p.lng,timestamp:pos.timestamp};
    atualizarMapa(mapaCaminhada,p.lat,p.lng);
    if ($('modal-sos').open) prepararSos();
    var id=walkId, controller=novoController();
    if (controller) enviosPendentes.push(controller);
    requisicaoJson('/api/walk/'+encodeURIComponent(id)+'/pos',{method:'POST',body:{lat:p.lat,lng:p.lng}},controller).then(function(){
      if (controller) removerPendente(controller);
      if (estado!=='active' || walkId!==id) return;
      envios++;
      $('st-envios').textContent=envios;
      $('st-status').textContent='OK';
      limparErroAtivo();
    },function(erro){
      if (controller) removerPendente(controller);
      if (foiAbortado(erro) || estado!=='active' || walkId!==id) return;
      if (erro && (erro.status===404 || erro.status===410)) {
        concluirExclusao();
        return;
      }
      $('st-status').textContent='Erro envio';
      mostrarErroAtivo('Não foi possível enviar uma atualização ao servidor. O GPS continua ativo e novas posições serão tentadas; se o problema persistir, encerre a caminhada.');
    });
  }

  function erroPos(erro){
    if (estado!=='active') return;
    $('st-status').textContent='Falha GPS';
    mostrarErroAtivo(mensagemErroGeo(erro,false)+' O acompanhamento pode permanecer sem novas posições até o sinal voltar; você pode encerrar a caminhada.');
    if (erro && erro.code===1 && watchId!==null) {
      navigator.geolocation.clearWatch(watchId);
      watchId=null;
    }
  }

  function pararSensores(){
    if (watchId!==null) {
      navigator.geolocation.clearWatch(watchId);
      watchId=null;
    }
    if (timerRelogio!==null) {
      clearInterval(timerRelogio);
      timerRelogio=null;
    }
    enviosPendentes.slice().forEach(function(controller){ try { controller.abort(); } catch(e){} });
    enviosPendentes=[];
    if (wakeLock) {
      try { wakeLock.release(); } catch(e){}
      wakeLock=null;
    }
  }

  function limparDadosCaminhada(){
    ultimaPos=null;
    inicioTs=null;
    envios=0;
    $('inp-link').value='';
    $('btn-whats').href='#';
    $('btn-sos-whats').href='https://wa.me/';
    $('copy-status').textContent='';
    $('sos-posicao').textContent='';
    limparMapa(mapaCaminhada);
  }

  function iniciarSessao(pos,dados,id){
    walkId=id;
    estado='active';
    var p=extrairPosicao(pos.coords);
    ultimaPos={lat:p.lat,lng:p.lng,timestamp:pos.timestamp};
    inicioTs=primeiraData(dados,['startedAt','createdAt','startTime','started_at'])||timestampValido(pos.timestamp)||Date.now();
    var link=linkAcompanhamento(id);
    $('inp-link').value=link;
    $('btn-whats').href='https://wa.me/?text='+encodeURIComponent('Estou compartilhando minha caminhada com você. Abra este link para acompanhar as posições enquanto a sessão estiver ativa: '+link);
    $('card-inicio').hidden=true;
    $('msg-ok').hidden=true;
    $('painel-ativo').hidden=false;
    $('st-envios').textContent='0';
    $('st-status').textContent='OK';
    limparErroAtivo();
    atualizarMapa(mapaCaminhada,p.lat,p.lng);
    atualizarRelogio();
    timerRelogio=setInterval(atualizarRelogio,1000);
    try {
      watchId=navigator.geolocation.watchPosition(aoReceberPos,erroPos,{enableHighAccuracy:true,maximumAge:5000,timeout:20000});
    } catch(e) {
      watchId=null;
      $('st-status').textContent='Falha GPS';
      mostrarErroAtivo('O navegador não permitiu iniciar o acompanhamento contínuo do GPS. A sessão foi criada, mas pode não receber novas posições. Encerre a caminhada ou use a consulta manual de endereço.');
    }
    if (navigator.wakeLock && navigator.wakeLock.request) {
      try {
        navigator.wakeLock.request('screen').then(function(lock){ if (estado==='active') wakeLock=lock; else if (lock) lock.release(); }).catch(function(){});
      } catch(e){}
    }
  }

  function restaurarBotaoInicio(){
    estado='idle';
    $('btn-iniciar').disabled=!$('chk-consentimento').checked;
    $('btn-iniciar').innerHTML='&#128205; Iniciar caminhada compartilhada';
    createController=null;
  }

  function falhaCriacao(erro){
    if (foiAbortado(erro) && estado==='unloading') return;
    restaurarBotaoInicio();
    mostrarErroInicio('Não foi possível criar a caminhada no servidor. Nenhum monitoramento contínuo foi iniciado. Verifique sua conexão e tente novamente; para compartilhar ao vivo, o serviço de caminhada precisa estar disponível.');
  }

  function solicitarInicio(){
    if (estado!=='idle') return;
    if (!$('chk-consentimento').checked) {
      mostrarErroInicio('Confirme o consentimento da pessoa acompanhada antes de solicitar a localização.');
      return;
    }
    limparErroInicio();
    if (!navigator.geolocation) {
      mostrarErroInicio('Este navegador não oferece geolocalização. Nenhuma posição foi coletada e nenhuma caminhada foi criada. Use a alternativa manual de consulta de endereço.');
      return;
    }
    if (location.protocol!=='https:' && location.hostname!=='localhost' && location.hostname!=='127.0.0.1') {
      mostrarErroInicio('O navegador exige uma conexão HTTPS segura para permitir o GPS. Abra a versão segura do Portal ou use a alternativa manual de consulta de endereço.');
      return;
    }
    estado='requesting';
    $('btn-iniciar').disabled=true;
    $('btn-iniciar').textContent='Solicitando sua posição…';
    createController=novoController();
    navigator.geolocation.getCurrentPosition(function(pos){
      if (estado!=='requesting') return;
      if (!$('chk-consentimento').checked) {
        restaurarBotaoInicio();
        mostrarErroInicio('O consentimento foi retirado antes da criação. Nenhuma caminhada foi criada e nenhum monitoramento contínuo foi iniciado.');
        return;
      }
      var p=extrairPosicao(pos&&pos.coords);
      if (!p) {
        restaurarBotaoInicio();
        mostrarErroInicio('O GPS retornou coordenadas inválidas. Nenhuma caminhada foi criada. Tente novamente ou use a consulta manual.');
        return;
      }
      $('btn-iniciar').textContent='Criando sessão segura…';
      requisicaoJson('/api/walk',{method:'POST',body:{lat:p.lat,lng:p.lng}},createController).then(function(dados){
        createController=null;
        var id=idResposta(dados);
        if (estado==='unloading') {
          if (id) fetch('/api/walk/'+encodeURIComponent(id),{method:'DELETE',credentials:'same-origin',keepalive:true}).catch(function(){});
          return;
        }
        if (estado!=='requesting') return;
        if (!id) {
          restaurarBotaoInicio();
          mostrarErroInicio('O servidor respondeu sem o identificador da caminhada. O acompanhamento contínuo não foi iniciado. Informe este problema ao suporte ou use a consulta manual.');
          return;
        }
        if (!$('chk-consentimento').checked) {
          fetch('/api/walk/'+encodeURIComponent(id),{method:'DELETE',credentials:'same-origin',keepalive:true}).catch(function(){});
          restaurarBotaoInicio();
          mostrarErroInicio('O consentimento foi retirado. O acompanhamento contínuo não foi iniciado e foi solicitada a exclusão da sessão criada.');
          return;
        }
        iniciarSessao(pos,dados,id);
      },falhaCriacao);
    },function(erro){
      if (estado==='unloading') return;
      restaurarBotaoInicio();
      mostrarErroInicio(mensagemErroGeo(erro,true));
    },{enableHighAccuracy:true,maximumAge:0,timeout:20000});
  }

  function concluirExclusao(){
    estado='ended';
    deleteController=null;
    pararSensores();
    fecharSos();
    limparDadosCaminhada();
    walkId=null;
    $('painel-ativo').hidden=true;
    $('msg-ok').hidden=false;
    window.scrollTo(0,0);
  }

  function finalizarCaminhada(){
    if ((estado!=='active' && estado!=='ending-failed') || !walkId) return;
    estado='ending';
    pararSensores();
    fecharSos();
    $('btn-cheguei').disabled=true;
    $('btn-sos').disabled=true;
    $('btn-cheguei').textContent='Encerrando no servidor…';
    var id=walkId;
    deleteController=novoController();
    requisicaoJson('/api/walk/'+encodeURIComponent(id),{method:'DELETE',keepalive:true},deleteController).then(concluirExclusao,function(erro){
      deleteController=null;
      if (erro && (erro.status===404 || erro.status===410)) {
        concluirExclusao();
        return;
      }
      if (estado==='unloading') return;
      estado='ending-failed';
      $('st-status').textContent='Encerramento pendente';
      $('btn-cheguei').disabled=false;
      $('btn-cheguei').textContent='Tentar encerrar novamente';
      mostrarErroAtivo('O GPS e os novos envios foram interrompidos, mas o servidor não confirmou o encerramento. Tente novamente antes de sair. Se você sair agora, uma última solicitação de exclusão será enviada, mas não poderá ser confirmada nesta página.');
    });
  }

  function copiarLink(){
    var campo=$('inp-link'), botao=$('btn-copiar');
    if (!campo.value) return;
    campo.focus(); campo.select();
    function sucesso(){
      $('copy-status').textContent='Link copiado.';
      botao.textContent='Copiado!';
      setTimeout(function(){ botao.textContent='Copiar'; },2000);
    }
    function alternativa(){
      var copiado=false;
      campo.focus(); campo.select();
      try { copiado=document.execCommand('copy'); } catch(e){}
      if (copiado) sucesso();
      else $('copy-status').textContent='A cópia automática não foi permitida. O link está selecionado; use a opção Copiar do navegador.';
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try { navigator.clipboard.writeText(campo.value).then(sucesso,alternativa); }
      catch(e) { alternativa(); }
    } else alternativa();
  }

  function limparConsultaMonitor(){
    if (monitor.timer!==null) {
      clearTimeout(monitor.timer);
      monitor.timer=null;
    }
    if (monitor.controller) {
      try { monitor.controller.abort(); } catch(e){}
      monitor.controller=null;
    }
    monitor.geracao++;
  }

  function pararMonitor(mostrarMensagem){
    monitor.ativo=false;
    limparConsultaMonitor();
    limparMapa(monitor.mapa);
    monitor.chaves=Object.create(null);
    monitor.ultimoTs=null;
    if (mostrarMensagem) {
      $('painel-monitor').hidden=true;
      $('msg-monitor').hidden=false;
      $('msg-monitor-titulo').textContent='Acompanhamento pausado';
      $('msg-monitor-texto').textContent='As consultas ao servidor foram interrompidas nesta tela. A caminhada da outra pessoa não foi encerrada.';
      $('btn-retomar-monitor').hidden=false;
    }
  }

  function monitorFinalizado(titulo,mensagem){
    monitor.ativo=false;
    limparConsultaMonitor();
    limparMapa(monitor.mapa);
    monitor.chaves=Object.create(null);
    monitor.ultimoTs=null;
    $('painel-monitor').hidden=true;
    $('msg-monitor').hidden=false;
    $('msg-monitor-titulo').textContent=titulo;
    $('msg-monitor-texto').textContent=mensagem;
    $('btn-retomar-monitor').hidden=true;
  }

  function agendarMonitor(atraso){
    if (!monitor.ativo || document.hidden) return;
    if (monitor.timer!==null) clearTimeout(monitor.timer);
    var geracao=monitor.geracao;
    monitor.timer=setTimeout(function(){
      monitor.timer=null;
      if (!monitor.ativo || geracao!==monitor.geracao || document.hidden) return;
      consultarMonitor();
    },atraso);
  }

  function processarPontoMonitor(ponto,dadosSessao){
    var p=extrairPosicao(ponto);
    if (!p) return;
    var ts=primeiraData(p.fonte,['updatedAt','updated_at','timestamp','recordedAt','createdAt','time','t']);
    if (ts===null) ts=dataResposta(dadosSessao);
    var chave=String(p.lat)+','+String(p.lng)+','+String(ts===null?'sem-data':ts);
    if (!monitor.chaves[chave]) {
      monitor.chaves[chave]=true;
      atualizarMapa(monitor.mapa,p.lat,p.lng);
      $('st-pontos').textContent=monitor.mapa.rota.length;
    }
    if (ts!==null && (monitor.ultimoTs===null || ts>monitor.ultimoTs)) monitor.ultimoTs=ts;
  }

  function sessaoEncerrada(dados){
    if (!dados) return false;
    if (dados.active===false || dados.ended===true || dados.expired===true) return true;
    var status=String(dados.status||dados.state||'').toLowerCase();
    return ['ended','finished','completed','deleted','closed','expired','encerrada','encerrado','chegou'].indexOf(status)>=0;
  }

  function processarMonitor(dados){
    var sessao=dados&&(dados.walk||dados.session)?(dados.walk||dados.session):dados;
    if (!sessao || typeof sessao!=='object') throw new Error('Resposta de acompanhamento inválida.');
    var historico=sessao.positions||sessao.route||sessao.path||sessao.history;
    if (historico && historico.length) {
      for (var i=0;i<historico.length;i++) processarPontoMonitor(historico[i],sessao);
    }
    processarPontoMonitor(sessao,sessao);
    var ts=dataResposta(sessao);
    if (ts!==null && (monitor.ultimoTs===null || ts>monitor.ultimoTs)) monitor.ultimoTs=ts;
    $('st-atualizado').textContent=formatarData(monitor.ultimoTs);
    if (monitor.ultimoTs!==null && Date.now()-monitor.ultimoTs>120000) {
      $('estado-monitor').textContent='Sem nova posição há mais de 2 minutos';
    } else $('estado-monitor').textContent=monitor.mapa.rota.length?'Posições compartilhadas':'Aguardando posição compartilhada';
    if (sessaoEncerrada(sessao)) {
      var fim=primeiraData(sessao,['endedAt','finishedAt','updatedAt']);
      monitorFinalizado('Caminhada encerrada','O servidor informou o encerramento desta caminhada'+(fim===null?'.':' em '+formatarData(fim)+'.')+' As consultas foram interrompidas.');
      return false;
    }
    return true;
  }

  function consultarMonitor(){
    if (!monitor.ativo || !monitor.id || document.hidden) return;
    var id=monitor.id, geracao=monitor.geracao, controller=novoController();
    monitor.controller=controller;
    $('st-conexao').textContent='Consultando';
    requisicaoJson('/api/walk/'+encodeURIComponent(id),{method:'GET',cache:'no-store'},controller).then(function(dados){
      if (!monitor.ativo || monitor.id!==id || geracao!==monitor.geracao) return;
      monitor.controller=null;
      var continuar;
      try { continuar=processarMonitor(dados); }
      catch(e) {
        monitor.falhas++;
        var atrasoInvalido=Math.min(POLL_MAX,POLL_ERRO*Math.pow(2,monitor.falhas-1));
        $('st-conexao').textContent='Resposta inválida — nova tentativa em '+Math.round(atrasoInvalido/1000)+' s';
        $('erro-monitor-texto').textContent='O servidor retornou dados de caminhada em um formato inválido. Uma nova consulta será feita em '+Math.round(atrasoInvalido/1000)+' segundos, com espera progressiva; a alternativa de endereço manual está disponível abaixo.';
        $('erro-monitor').hidden=false;
        agendarMonitor(atrasoInvalido);
        return;
      }
      if (!continuar || !monitor.ativo) return;
      monitor.falhas=0;
      $('erro-monitor').hidden=true;
      $('st-conexao').textContent='Atualizado';
      agendarMonitor(POLL_NORMAL);
    },function(erro){
      if (!monitor.ativo || monitor.id!==id || geracao!==monitor.geracao || foiAbortado(erro)) return;
      monitor.controller=null;
      if (erro && (erro.status===404 || erro.status===410)) {
        monitorFinalizado('Caminhada indisponível','O servidor informou que esta caminhada não existe mais ou foi encerrada. As consultas foram interrompidas.');
        return;
      }
      monitor.falhas++;
      var atraso=Math.min(POLL_MAX,POLL_ERRO*Math.pow(2,monitor.falhas-1));
      $('st-conexao').textContent='Erro — nova tentativa em '+Math.round(atraso/1000)+' s';
      $('erro-monitor-texto').textContent='Não foi possível consultar a caminhada. A próxima tentativa ocorrerá em '+Math.round(atraso/1000)+' segundos, com espera progressiva em caso de novas falhas. Enquanto isso, nenhuma posição nova é presumida.';
      $('erro-monitor').hidden=false;
      agendarMonitor(atraso);
    });
  }

  function iniciarMonitor(id){
    pararMonitor(false);
    monitor.id=id;
    monitor.ativo=true;
    monitor.falhas=0;
    monitor.chaves=Object.create(null);
    monitor.ultimoTs=null;
    $('card-inicio').hidden=true;
    $('passos').hidden=true;
    $('card-dicas').hidden=true;
    $('msg-ok').hidden=true;
    $('msg-monitor').hidden=true;
    $('painel-monitor').hidden=false;
    $('hero-badge').textContent='Acompanhamento ao vivo';
    $('hero-titulo').textContent='Acompanhar Caminhada';
    $('hero-sub').textContent='Veja somente as posições compartilhadas pela pessoa que iniciou esta caminhada.';
    $('st-atualizado').textContent='Aguardando retorno';
    $('st-pontos').textContent='0';
    $('st-conexao').textContent='Conectando';
    $('estado-monitor').textContent='Acompanhamento compartilhado';
    $('erro-monitor').hidden=true;
    document.title='Acompanhar Caminhada — Portal Segurança Global';
    consultarMonitor();
  }

  $('chk-consentimento').addEventListener('change',function(){
    if (estado==='idle') $('btn-iniciar').disabled=!this.checked;
    if (this.checked) limparErroInicio();
  });
  $('btn-iniciar').addEventListener('click',solicitarInicio);
  $('btn-cheguei').addEventListener('click',finalizarCaminhada);
  $('btn-copiar').addEventListener('click',copiarLink);
  $('btn-sos').addEventListener('click',abrirSos);
  $('btn-sos-fechar').addEventListener('click',fecharSos);
  $('btn-parar-monitor').addEventListener('click',function(){ pararMonitor(true); });
  $('btn-retomar-monitor').addEventListener('click',function(){ if (monitor.id) iniciarMonitor(monitor.id); });

  document.addEventListener('visibilitychange',function(){
    if (!monitor.ativo) return;
    if (document.hidden) limparConsultaMonitor();
    else agendarMonitor(0);
  });

  window.addEventListener('pagehide',function(){
    if (monitor.ativo) pararMonitor(false);
    if ((estado==='active' || estado==='ending-failed') && walkId) {
      var id=walkId;
      estado='unloading';
      pararSensores();
      fetch('/api/walk/'+encodeURIComponent(id),{method:'DELETE',credentials:'same-origin',keepalive:true}).catch(function(){});
    } else if (estado==='requesting') {
      estado='unloading';
      if (createController) {
        try { createController.abort(); } catch(e){}
      }
    }
  });

  var idInicial=null;
  try { idInicial=new URL(window.location.href).searchParams.get('acompanhar'); } catch(e){}
  if (idInicial) {
    if (idInicial.length<=128 && /^[A-Za-z0-9_-]+$/.test(idInicial)) iniciarMonitor(idInicial);
    else {
      $('card-inicio').hidden=true;
      $('passos').hidden=true;
      $('msg-monitor').hidden=false;
      $('msg-monitor-titulo').textContent='Link de acompanhamento inválido';
      $('msg-monitor-texto').textContent='O código recebido não é válido. Peça um novo link à pessoa que iniciou a caminhada.';
      $('btn-retomar-monitor').hidden=true;
    }
  }
})();
