
(function(){
  var EDICOES={
  br:{h:'pt-BR',g:'BR',c:'BR:pt-419',n:'Brasil',q:'pt'},
  us:{h:'en-US',g:'US',c:'US:en',n:'Estados Unidos',q:'en'},
  ca:{h:'en-CA',g:'CA',c:'CA:en',n:'Canadá',q:'en'},
  mx:{h:'es-419',g:'MX',c:'MX:es',n:'México',q:'es'},
  ar:{h:'es-419',g:'AR',c:'AR:es',n:'Argentina',q:'es'},
  co:{h:'es-419',g:'CO',c:'CO:es',n:'Colômbia',q:'es'},
  cl:{h:'es-419',g:'CL',c:'CL:es',n:'Chile',q:'es'},
  pe:{h:'es-419',g:'PE',c:'PE:es',n:'Peru',q:'es'},
  uy:{h:'es-419',g:'UY',c:'UY:es',n:'Uruguai',q:'es'},
  py:{h:'es-419',g:'PY',c:'PY:es',n:'Paraguai',q:'es'},
  ve:{h:'es-419',g:'VE',c:'VE:es',n:'Venezuela',q:'es'},
  bo:{h:'es-419',g:'BO',c:'BO:es',n:'Bolívia',q:'es'},
  ec:{h:'es-419',g:'EC',c:'EC:es',n:'Equador',q:'es'},
  cu:{h:'es-419',g:'CU',c:'CU:es',n:'Cuba',q:'es'},
  pa:{h:'es-419',g:'PA',c:'PA:es',n:'Panamá',q:'es'},
  cr:{h:'es-419',g:'CR',c:'CR:es',n:'Costa Rica',q:'es'},
  pt:{h:'pt-PT',g:'PT',c:'PT:pt-150',n:'Portugal',q:'pt'},
  gb:{h:'en-GB',g:'GB',c:'GB:en',n:'Reino Unido',q:'en'},
  ie:{h:'en',g:'IE',c:'IE:en',n:'Irlanda',q:'en'},
  es:{h:'es',g:'ES',c:'ES:es',n:'Espanha',q:'es'},
  fr:{h:'fr',g:'FR',c:'FR:fr',n:'França',q:'fr'},
  be:{h:'fr',g:'BE',c:'BE:fr',n:'Bélgica',q:'fr'},
  de:{h:'de',g:'DE',c:'DE:de',n:'Alemanha',q:'de'},
  at:{h:'de',g:'AT',c:'AT:de',n:'Áustria',q:'de'},
  ch:{h:'de',g:'CH',c:'CH:de',n:'Suíça',q:'de'},
  it:{h:'it',g:'IT',c:'IT:it',n:'Itália',q:'it'},
  nl:{h:'nl',g:'NL',c:'NL:nl',n:'Holanda',q:'en'},
  se:{h:'sv',g:'SE',c:'SE:sv',n:'Suécia',q:'en'},
  dk:{h:'da',g:'DK',c:'DK:da',n:'Dinamarca',q:'en'},
  fi:{h:'fi',g:'FI',c:'FI:fi',n:'Finlândia',q:'en'},
  no:{h:'no',g:'NO',c:'NO:no',n:'Noruega',q:'en'},
  pl:{h:'pl',g:'PL',c:'PL:pl',n:'Polônia',q:'en'},
  ua:{h:'uk',g:'UA',c:'UA:uk',n:'Ucrânia',q:'en'},
  gr:{h:'el',g:'GR',c:'GR:el',n:'Grécia',q:'en'},
  cz:{h:'cs',g:'CZ',c:'CZ:cs',n:'Rep. Tcheca',q:'en'},
  ro:{h:'ro',g:'RO',c:'RO:ro',n:'Romênia',q:'en'},
  hu:{h:'hu',g:'HU',c:'HU:hu',n:'Hungria',q:'en'},
  hr:{h:'hr',g:'HR',c:'HR:hr',n:'Croácia',q:'en'},
  jp:{h:'ja',g:'JP',c:'JP:ja',n:'Japão',q:'ja'},
  cn:{h:'zh-Hans',g:'CN',c:'CN:zh-Hans',n:'China',q:'zh'},
  kr:{h:'ko',g:'KR',c:'KR:ko',n:'Coreia do Sul',q:'ko'},
  kp:{h:'ko',g:'KR',c:'KR:ko',n:'Coreia do Norte',q:'ko'},
  in:{h:'en-IN',g:'IN',c:'IN:en',n:'Índia',q:'en'},
  au:{h:'en-AU',g:'AU',c:'AU:en',n:'Austrália',q:'en'},
  nz:{h:'en',g:'NZ',c:'NZ:en',n:'Nova Zelândia',q:'en'},
  id:{h:'id',g:'ID',c:'ID:id',n:'Indonésia',q:'en'},
  th:{h:'th',g:'TH',c:'TH:th',n:'Tailândia',q:'en'},
  vn:{h:'vi',g:'VN',c:'VN:vi',n:'Vietnã',q:'en'},
  ph:{h:'en',g:'PH',c:'PH:en',n:'Filipinas',q:'en'},
  my:{h:'en',g:'MY',c:'MY:en',n:'Malásia',q:'en'},
  sg:{h:'en',g:'SG',c:'SG:en',n:'Singapura',q:'en'},
  pk:{h:'en',g:'PK',c:'PK:en',n:'Paquistão',q:'en'},
  tr:{h:'tr',g:'TR',c:'TR:tr',n:'Turquia',q:'en'},
  ir:{h:'fa',g:'IR',c:'IR:fa',n:'Irã',q:'en'},
  iq:{h:'ar',g:'IQ',c:'IQ:ar',n:'Iraque',q:'ar'},
  jo:{h:'ar',g:'JO',c:'JO:ar',n:'Jordânia',q:'ar'},
  bd:{h:'bn',g:'BD',c:'BD:bn',n:'Bangladesh',q:'en'},
  il:{h:'en',g:'IL',c:'IL:en',n:'Israel',q:'en'},
  sa:{h:'ar',g:'SA',c:'SA:ar',n:'Arábia Saudita',q:'ar'},
  ae:{h:'ar',g:'AE',c:'AE:ar',n:'Emirados Árabes',q:'ar'},
  qa:{h:'ar',g:'QA',c:'QA:ar',n:'Qatar',q:'ar'},
  eg:{h:'ar',g:'EG',c:'EG:ar',n:'Egito',q:'ar'},
  ma:{h:'fr',g:'MA',c:'MA:fr',n:'Marrocos',q:'fr'},
  za:{h:'en',g:'ZA',c:'ZA:en',n:'África do Sul',q:'en'},
  ng:{h:'en',g:'NG',c:'NG:en',n:'Nigéria',q:'en'},
  ke:{h:'en',g:'KE',c:'KE:en',n:'Quênia',q:'en'},
  et:{h:'en',g:'ET',c:'ET:en',n:'Etiópia',q:'en'},
  gh:{h:'en',g:'GH',c:'GH:en',n:'Gana',q:'en'},
  tz:{h:'sw',g:'TZ',c:'TZ:sw',n:'Tanzânia',q:'en'},
  ao:{h:'pt-PT',g:'AO',c:'AO:pt-150',n:'Angola',q:'pt'},
  mz:{h:'pt-PT',g:'MZ',c:'MZ:pt-150',n:'Moçambique',q:'pt'},
  en:{h:'en-US',g:'US',c:'US:en',n:'Mundo (inglês)',q:'en'}
};

  var CONSULTAS={
  pt:[
    {q:'seguranca publica cameras vigilancia',l:'Segurança',t:'tec',w:'7d'},
    {q:'roubo furto veiculos rastreador',l:'Automotivo',t:'aut',w:'14d'},
    {q:'aplicativo protecao seguranca pessoal',l:'Proteção',t:'pro',w:0},
    {q:'coleira GPS pet cachorro gato perdido',l:'Pets',t:'pet',w:'30d'},
    {q:'furto roubo bicicleta trava',l:'Bikes',t:'bike',w:'30d'},
    {q:'roubo furto moto rastreador antifurto',l:'Motos',t:'moto',w:'14d'},
  ],
  en:[
    {q:'public safety security cameras surveillance',l:'Security',t:'tec',w:'7d'},
    {q:'car theft vehicle tracker stolen',l:'Vehicles',t:'aut',w:'14d'},
    {q:'personal safety protection app',l:'Protection',t:'pro',w:0},
    {q:'pet GPS tracker dog cat lost',l:'Pets',t:'pet',w:'30d'},
    {q:'bicycle theft bike lock stolen',l:'Bikes',t:'bike',w:'30d'},
    {q:'motorcycle theft anti-theft tracker',l:'Motorcycles',t:'moto',w:'14d'},
  ],
  es:[
    {q:'seguridad publica camaras vigilancia',l:'Seguridad',t:'tec',w:'7d'},
    {q:'robo coches vehiculos rastreador',l:'Vehículos',t:'aut',w:'14d'},
    {q:'app proteccion personal seguridad',l:'Protección',t:'pro',w:0},
    {q:'collar GPS perro gato perdido',l:'Mascotas',t:'pet',w:'30d'},
    {q:'robo bicicletas candado',l:'Bicicletas',t:'bike',w:'30d'},
    {q:'robo motos rastreador antirrobo',l:'Motos',t:'moto',w:'14d'},
  ],
  fr:[
    {q:'securite publique cameras videosurveillance',l:'Sécurité',t:'tec',w:'7d'},
    {q:'vol voitures vehicules traceur',l:'Véhicules',t:'aut',w:'14d'},
    {q:'application securite protection personnelle',l:'Protection',t:'pro',w:0},
    {q:'collier GPS chien chat perdu',l:'Animaux',t:'pet',w:'30d'},
    {q:'vol velos antivol',l:'Vélos',t:'bike',w:'30d'},
    {q:'vol motos traceur antivol',l:'Motos',t:'moto',w:'14d'},
  ],
  de:[
    {q:'oeffentliche sicherheit ueberwachungskameras',l:'Sicherheit',t:'tec',w:'7d'},
    {q:'autodiebstahl kfz ortungsgeraet',l:'Fahrzeuge',t:'aut',w:'14d'},
    {q:'sicherheitsapp personenschutz',l:'Schutz',t:'pro',w:0},
    {q:'GPS tracker hund vermisst',l:'Haustiere',t:'pet',w:'30d'},
    {q:'fahrraddiebstahl schloss',l:'Fahrräder',t:'bike',w:'30d'},
    {q:'motorraddiebstahl diebstahlschutz',l:'Motorräder',t:'moto',w:'14d'},
  ],
  it:[
    {q:'sicurezza pubblica telecamere videosorveglianza',l:'Sicurezza',t:'tec',w:'7d'},
    {q:'furti auto veicoli localizzatore',l:'Veicoli',t:'aut',w:'14d'},
    {q:'app sicurezza protezione personale',l:'Protezione',t:'pro',w:0},
    {q:'collare GPS cane gatto smarrito',l:'Animali',t:'pet',w:'30d'},
    {q:'furto biciclette lucchetto',l:'Bici',t:'bike',w:'30d'},
    {q:'furto moto localizzatore antifurto',l:'Moto',t:'moto',w:'14d'},
  ],
  ja:[
    {q:'防犯カメラ 治安',l:'安全',t:'tec',w:'7d'},
    {q:'車 盗難 GPS',l:'車両',t:'aut',w:'14d'},
    {q:'防犯ブザー アプリ 安全',l:'保護',t:'pro',w:0},
    {q:'犬 猫 迷子 GPS',l:'ペット',t:'pet',w:'30d'},
    {q:'自転車 盗難 鍵',l:'自転車',t:'bike',w:'30d'},
    {q:'バイク 盗難 防盗',l:'バイク',t:'moto',w:'14d'},
  ],
  zh:[
    {q:'公共安全 监控摄像',l:'安全',t:'tec',w:'7d'},
    {q:'汽车 盗窃 追踪',l:'汽车',t:'aut',w:'14d'},
    {q:'个人防护 安全应用',l:'保护',t:'pro',w:0},
    {q:'宠物 GPS 走失',l:'宠物',t:'pet',w:'30d'},
    {q:'自行车 被盗 车锁',l:'自行车',t:'bike',w:'30d'},
    {q:'摩托车 盗窃 防盗',l:'摩托车',t:'moto',w:'14d'},
  ],
  ru:[
    {q:'общественная безопасность камеры наблюдения',l:'Безопасность',t:'tec',w:'7d'},
    {q:'угон автомобилей маячок GPS',l:'Авто',t:'aut',w:'14d'},
    {q:'приложение личная безопасность',l:'Защита',t:'pro',w:0},
    {q:'GPS ошейник собака пропала',l:'Питомцы',t:'pet',w:'30d'},
    {q:'кража велосипедов замок',l:'Велосипеды',t:'bike',w:'30d'},
    {q:'угон мотоциклов сигнализация',l:'Мото',t:'moto',w:'14d'},
  ],
  ar:[
    {q:'الأمن العام كاميرات المراقبة',l:'الأمن',t:'tec',w:'7d'},
    {q:'سرقة السيارات جهاز تتبع',l:'سيارات',t:'aut',w:'14d'},
    {q:'تطبيق الحماية الشخصية',l:'حماية',t:'pro',w:0},
    {q:'طوق GPS كلب ضائع',l:'حيوانات',t:'pet',w:'30d'},
    {q:'سرقة الدراجات الهوائية قفل',l:'دراجات',t:'bike',w:'30d'},
    {q:'سرقة الدراجات النارية',l:'دراجات نارية',t:'moto',w:'14d'},
  ],
  ko:[
    {q:'공안 CCTV 치안',l:'안전',t:'tec',w:'7d'},
    {q:'차량 절도 트래커',l:'차량',t:'aut',w:'14d'},
    {q:'안전 앱 여성 보호',l:'보호',t:'pro',w:0},
    {q:'강아지 실종 GPS',l:'반려동물',t:'pet',w:'30d'},
    {q:'자전거 도난 잠금장치',l:'자전거',t:'bike',w:'30d'},
    {q:'오토바이 도난',l:'오토바이',t:'moto',w:'14d'},
  ],
  0:[]
};

  var LANG_PAIS={'pt-BR':'br','en-US':'us','es':'es','fr':'fr','de':'de','it':'it','ja':'jp','zh':'cn','ru':'ru','ar':'sa','ko':'kr'};
  var controller = null;
  function bandeira(cc){
    try { return String.fromCodePoint.apply(null, cc.toUpperCase().split('').map(function(ch){ return 127397+ch.charCodeAt(0); })); }
    catch(e){ return ''; }
  }
  function paisAtual(){
    try { var s=localStorage.getItem('psg_feed_pais'); if (s && EDICOES[s]) return s; } catch(e){}
    return 'br';
  }
  function fmtData(value, locale){
    var date = new Date(value);
    return isNaN(date.getTime()) ? 'Data não informada' : date.toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
  }
  function atualizarCabecalho(cc,ed){
    var titulo=document.getElementById('feed-titulo');
    if (titulo) titulo.textContent=(cc==='br')?'Últimas notícias de segurança':'Últimas notícias — '+bandeira(cc)+' '+ed.n;
    var pais=document.getElementById('feed-pais');
    if (pais) pais.textContent=bandeira(cc)+' '+ed.n;
  }
  function marcarFlag(cc){
    document.querySelectorAll('.flag-item.selecionada').forEach(function(x){x.classList.remove('selecionada');});
    var alvo=document.querySelector('.flag-item[data-pais="'+cc+'"]');
    if(alvo) alvo.classList.add('selecionada');
  }
  function mostrarErro(grid,message,cc){
    grid.innerHTML='';
    var box=document.createElement('div');
    box.style.cssText='grid-column:1/-1;padding:1rem;color:var(--text-secondary);';
    box.textContent=message+' ';
    var retry=document.createElement('button');
    retry.type='button'; retry.textContent='Tentar novamente';
    retry.addEventListener('click',function(){carregar(cc);});
    box.appendChild(retry); grid.appendChild(box);
  }
  async function carregar(cc){
    cc=cc||paisAtual();
    var ed=EDICOES[cc]||EDICOES.br;
    atualizarCabecalho(cc,ed); marcarFlag(cc);
    var grid=document.getElementById('feed-grid-index');
    if(!grid) return;
    grid.innerHTML='<p style="grid-column:1/-1;color:var(--text-secondary);">Carregando as últimas notícias...</p>';
    if(controller) controller.abort();
    controller=new AbortController();
    var timer=setTimeout(function(){controller.abort();},25000);
    var queries={pt:'segurança pública',es:'seguridad pública',en:'public safety',fr:'sécurité publique',de:'öffentliche Sicherheit',it:'sicurezza pubblica',ja:'公共安全',zh:'公共安全',ru:'общественная безопасность',ar:'السلامة العامة',ko:'공공 안전'};
    var params=new URLSearchParams({q:(queries[ed.q]||queries.en)+' when:7d',hl:ed.h,gl:ed.g,ceid:ed.c});
    try {
      var response=await fetch('/api/noticias?'+params,{signal:controller.signal,headers:{Accept:'application/json'}});
      var body=await response.json();
      if(!response.ok||!body.ok||!Array.isArray(body.itens)||!body.itens.length) throw new Error(body.error||'A fonte não retornou notícias.');
      grid.innerHTML='';
      body.itens.slice(0,6).forEach(function(item){
        var link=document.createElement('a'); link.className='feed-item'; link.href=item.link; link.target='_blank'; link.rel='noopener noreferrer';
        var top=document.createElement('div'); top.className='fi-top';
        var source=document.createElement('span'); source.className='fi-src'; source.textContent=item.source;
        var date=document.createElement('span'); date.className='fi-date'; date.textContent=fmtData(item.date,ed.h);
        top.append(source,date);
        var title=document.createElement('h3'); title.textContent=item.title;
        var arrow=document.createElement('span'); arrow.className='fi-arrow'; arrow.textContent='Ler na fonte →';
        link.append(top,title,arrow); grid.appendChild(link);
      });
      if(body.alternativa){
        var note=document.createElement('p'); note.style.gridColumn='1/-1'; note.textContent='A busca temática falhou; as notícias gerais acima estão identificadas pela fonte e não são alertas de segurança.'; grid.appendChild(note);
      }
    } catch(error) {
      if(error.name==='AbortError'&&controller.signal.aborted) mostrarErro(grid,'As notícias demoraram demais para carregar.',cc);
      else mostrarErro(grid,error.message||'Não foi possível carregar as notícias.',cc);
    } finally { clearTimeout(timer); }
  }
  function definir(cc){
    try{localStorage.setItem('psg_feed_pais',cc);}catch(e){}
    carregar(cc);
  }
  document.addEventListener('click',function(e){
    if(!e.target||!e.target.closest)return;
    var flag=e.target.closest('.flags-column .flag-item');
    if(flag){var cc=flag.getAttribute('data-pais');if(cc&&EDICOES[cc])definir(cc);return;}
    var mobile=e.target.closest('.mobile-lang-bar .mlb-flag');
    if(mobile){var cc2=LANG_PAIS[mobile.getAttribute('data-lang')];if(cc2&&EDICOES[cc2])definir(cc2);}
  });
  if(document.readyState!=='loading')carregar();else document.addEventListener('DOMContentLoaded',function(){carregar();});
  setInterval(function(){carregar();},15*60*1000);
})();
