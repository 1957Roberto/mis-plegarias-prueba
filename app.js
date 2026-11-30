

/* Mis plegarias - paso 190: núcleo criptográfico experimental, no integrado en UI.
 * No usa red, no guarda contraseñas ni PIN. La clave maestra vive en RAM.
 * No confundir un PIN corto con la contraseña de la bóveda.
 */
(function (root) {
  'use strict';
  const FORMAT = 'mis-plegarias-vault';
  const ITERATIONS = 600000;
  const MAX = 32 * 1024 * 1024;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  const bytes = n => crypto.getRandomValues(new Uint8Array(n));
  const hex = a => Array.from(a, x => x.toString(16).padStart(2,'0')).join('');
  function unhex(s, length) {
    if (typeof s !== 'string' || s.length % 2 || !/^[0-9a-f]+$/.test(s) ||
        (length !== undefined && s.length !== length*2) || s.length > MAX*2) throw Error('Formato inválido');
    const result = new Uint8Array(s.length/2);
    for(let i=0;i<result.length;i++) result[i]=parseInt(s.slice(i*2,i*2+2),16);
    return result;
  }
  const aad = (id, purpose) => encoder.encode(`${FORMAT}:1:${id}:${purpose}`);
  const aes = (raw, usage) => crypto.subtle.importKey('raw',raw,'AES-GCM',false,usage);
  function passwordOK(s) { return typeof s==='string' && Array.from(s).length>=12 && s.length<=1024; }
  async function passKey(s,salt) {
    if (!passwordOK(s)) throw Error('Contraseña inválida');
    const material=await crypto.subtle.importKey('raw',encoder.encode(s),'PBKDF2',false,['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITERATIONS},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  async function seal(key, data, id, purpose) {
    const iv=bytes(12);
    const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(id,purpose),tagLength:128},key,data);
    return {iv:hex(iv),data:hex(new Uint8Array(encrypted))};
  }
  async function open(key, box, id, purpose) {
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(box.iv,12),additionalData:aad(id,purpose),tagLength:128},key,unhex(box.data)));
  }
  function validateRecords(r) {
    if (!r || !Array.isArray(r.prayers) || !Array.isArray(r.gratitudes)) throw Error('Registros inválidos');
    for(const list of [r.prayers,r.gratitudes]) {
      if (!list.every(x=>x && typeof x.id==='string' && typeof x.text==='string') || new Set(list.map(x=>x.id)).size!==list.length) throw Error('Registros inválidos o duplicados');
    }
    return r;
  }
  function validateEnvelope(e) {
    if (!e || e.format!==FORMAT || e.version!==1 || e.iterations!==ITERATIONS) throw Error('Formato inválido');
    unhex(e.id,16); unhex(e.salt,16);
    for(const name of ['passwordWrap','recoveryWrap','records']) {
      if (!e[name]) throw Error('Formato inválido');
      unhex(e[name].iv,12);
      if(name==='records') { if(unhex(e[name].data).length<16) throw Error('Formato inválido'); }
      else unhex(e[name].data,48);
    }
    return e;
  }
  async function sealRecords(key,records,id) {
    const data=encoder.encode(JSON.stringify(validateRecords(records)));
    if(data.length>MAX-16) throw Error('Datos demasiado grandes');
    try { return await seal(key,data,id,'records'); } finally { data.fill(0); }
  }
  async function readRecords(key,e) {
    const clear=await open(key,e.records,e.id,'records');
    try { return validateRecords(JSON.parse(decoder.decode(clear))); } finally { clear.fill(0); }
  }
  async function create(records,password) {
    if (!passwordOK(password)) throw Error('Contraseña inválida');
    const raw=bytes(32), recovery=bytes(32), salt=bytes(16), id=hex(bytes(16));
    try {
      const key=await aes(raw,['encrypt','decrypt']);
      const passwordWrap=await seal(await passKey(password,salt),raw,id,'password');
      const recoveryWrap=await seal(await aes(recovery,['encrypt']),raw,id,'recovery');
      const envelope={format:FORMAT,version:1,iterations:ITERATIONS,id,salt:hex(salt),passwordWrap,recoveryWrap,records:await sealRecords(key,records,id)};
      return {envelope,recoveryCode:hex(recovery).match(/.{8}/g).join('-')};
    } finally { raw.fill(0); recovery.fill(0); }
  }
  async function unwrap(e, credential, method) {
    validateEnvelope(e);
    if(method==='password') return open(await passKey(credential,unhex(e.salt,16)),e.passwordWrap,e.id,'password');
    if(method!=='recovery' || typeof credential!=='string') throw Error('Credencial inválida');
    const recovery=unhex(credential.toLowerCase().replace(/[\s-]/g,''),32);
    try { return await open(await aes(recovery,['decrypt']),e.recoveryWrap,e.id,'recovery'); } finally { recovery.fill(0); }
  }
  async function unlock(e,credential,method='password') {
    const raw=await unwrap(e,credential,method);
    try {
      let key=await aes(raw,['encrypt','decrypt']);
      const records=await readRecords(key,e);
      // Opaque handle: no raw key returned. Releasing handle drops references; JS cannot guarantee RAM wiping.
      let closed=false;
      const session={records, async encrypt(next) {
        if(closed) throw Error('Bóveda cerrada');
        const box=await sealRecords(key,next,e.id);
        if(closed) throw Error('Bóveda cerrada');
        return {...e,records:box};
      },close(){closed=true;key=null;session.records=null;}};
      return session;
    } finally { raw.fill(0); }
  }
  async function resetPassword(e,credential,newPassword,method='recovery') {
    if(!passwordOK(newPassword)) throw Error('Contraseña inválida');
    const raw=await unwrap(e,credential,method);
    try {
      // Authenticate the records before issuing a replacement envelope.
      await readRecords(await aes(raw,['decrypt']),e);
      const salt=bytes(16);
      const passwordWrap=await seal(await passKey(newPassword,salt),raw,e.id,'password');
      return {...e,salt:hex(salt),passwordWrap};
    } finally { raw.fill(0); }
  }
  root.MPVault=Object.freeze({create,unlock,resetPassword,validateEnvelope});
})(globalThis);


;

/* Paso 191: almacenamiento experimental. No se activa desde la aplicación pública.
 * IndexedDB almacena un único sobre cifrado; compare-and-swap evita sobrescrituras
 * concurrentes. La migración no elimina los originales: requiere confirmación separada.
 */
(function(root){
 'use strict';
 
 const DB='mis-plegarias-beta-317-v1', STORE='vault', ID='primary';
 function dbOpen(){return new Promise((resolve,reject)=>{
   const req=indexedDB.open(DB,1);
   req.onupgradeneeded=()=>req.result.createObjectStore(STORE);
   req.onerror=()=>reject(req.error);
   req.onblocked=()=>reject(Error('Base bloqueada'));
   req.onsuccess=()=>{const db=req.result;db.onversionchange=()=>db.close();resolve(db);};
 });}
 async function read(){const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readonly');const req=tx.objectStore(STORE).get(ID);
   tx.oncomplete=()=>resolve(req.result||null);tx.onabort=()=>reject(tx.error||Error('Lectura abortada'));tx.onerror=()=>{};
 });}finally{db.close();}}
 async function cas(expected,envelope){const db=await dbOpen();try{return await new Promise((resolve,reject)=>{
   const tx=db.transaction(STORE,'readwrite');const store=tx.objectStore(STORE);const req=store.get(ID);let error;let next;
   req.onsuccess=()=>{try{
     const current=req.result||null;
     if((current?.revision??null)!==expected)throw Error('Conflicto: los datos cambiaron en otra sesión');
     next={revision:crypto.randomUUID(),envelope};store.put(next,ID);
   }catch(e){error=e;tx.abort();}};
   tx.oncomplete=()=>resolve(next);tx.onabort=()=>reject(error||tx.error||Error('Guardado abortado'));tx.onerror=()=>{};
 });}finally{db.close();}}
 async function prepare(password,records){
   const current=await read(); if(current && !current.envelope?.free)throw Error('Ya existe una bóveda'); if(current?.envelope?.free) records=current.envelope.records;
   const {envelope,recoveryCode}=await root.MPVault.create(records,password);
   const verified=await root.MPVault.unlock(envelope,password);
   try{if(JSON.stringify(verified.records)!==JSON.stringify(records))throw Error('Verificación fallida');}finally{verified.close();}
   return {envelope,recoveryCode,vaultId:envelope.id,expected:current?.revision??null};
 }
 async function confirmPrepared(prepared,code){
   if(!prepared?.envelope)throw Error('No hay bóveda preparada');
   const envelope=prepared.envelope;
   const verified=await root.MPVault.unlock(envelope,code,'recovery');
   try { return await cas(prepared.expected??null,envelope); } finally { verified.close(); }
 }

 async function open(credential,method='password'){
   const saved=await read();if(!saved)throw Error('No hay bóveda');
   let session=await root.MPVault.unlock(saved.envelope,credential,method),revision=saved.revision,closed=false,busy=false;
   const handle={get records(){if(closed)throw Error('Bóveda cerrada');return structuredClone(session.records);},
     async save(records){
       if(closed||busy)throw Error('Sesión no disponible');busy=true;
       try{const snapshot=structuredClone(records);const envelope=await session.encrypt(snapshot);
         if(closed)throw Error('Bóveda cerrada');
         const next=await cas(revision,envelope);revision=next.revision;
         // La clave se conserva en la sesión; actualizar solo la copia de trabajo.
         if(!closed)session.records=snapshot;
         return next.revision;
       }finally{busy=false;}
     },close(){closed=true;session.close();}};
   return handle;
 }
 async function reset(credential,password,method='recovery'){
   const saved=await read();if(!saved)throw Error('No hay bóveda');
   const updated=await root.MPVault.resetPassword(saved.envelope,credential,password,method);
   return (await cas(saved.revision,updated)).revision;
 }
 root.MPVaultStore=Object.freeze({mode:async()=>{const r=await read();return !r?"new":r.envelope?.free===true?"free":"protected";},createFree:()=>cas(null,{free:true,records:{prayers:[],gratitudes:[],pin:null}}),openFree:async()=>{const r=await read();if(!r?.envelope?.free)throw Error("Not free");let revision=r.revision,records=r.envelope.records,closed=false;return {free:true,get records(){if(closed)throw Error("Closed");return structuredClone(records);},async save(next){if(closed)throw Error("Closed");const copy=structuredClone(next);const saved=await cas(revision,{free:true,records:copy});revision=saved.revision;records=copy;},close(){closed=true;records=null;}};},prepare,confirmPrepared,open,reset,exists:async()=>Boolean(await read())});
})(globalThis);


;

'use strict';
const pilotMap = new Map();
const releaseOrigin=false;
const preferenceKey=k=>releaseOrigin?k:'mp-beta-317-'+k;
const pilotPrefs={getItem:k=>{try{return localStorage.getItem(preferenceKey(k))??pilotMap.get(k)??null;}catch{return pilotMap.get(k)??null;}},setItem:(k,v)=>{pilotMap.set(k,String(v));try{localStorage.setItem(preferenceKey(k),String(v));}catch{}}};
let pilotSession=null,pilotBusy=false,pilotRecovery='',pilotPrepared=null,pilotLast=Date.now();
let pilotPin=null,pilotQuick=false,pilotPinFails=0,pilotPinMode=null;


;

'use strict'; 

function ajustarLetra(valor) {
  const porcentaje = Number(valor);
  document.documentElement.style.fontSize = porcentaje + '%';
  document.getElementById('fontSizeValue').textContent = porcentaje + '%';
  pilotPrefs.setItem('mp-font-size', String(porcentaje));
}

document.addEventListener('DOMContentLoaded', () => {
  const control = document.getElementById('fontSize');
  if (!control) return;

  const guardado = Number(pilotPrefs.getItem('mp-font-size'));
  const inicial = guardado >= 100 && guardado <= 180 ? guardado : 100;

  control.value = inicial;
  ajustarLetra(inicial);

  control.addEventListener('input', () => {
    ajustarLetra(control.value);
  });
});

const dict={
es:{share:"Compartir",sharePreview:"Vista previa del mensaje",shareConfirm:"Revisé el texto y deseo compartirlo",shareInvite:"Incluir invitación a conocer Mis plegarias",shareSend:"Compartir ahora",shareCopied:"Mensaje copiado. Pegalo donde quieras compartirlo.",shareFail:"No fue posible compartir el mensaje.",name:'Mis plegarias',tagline:'Un espacio personal para recordar mis peticiones a Dios.',new:'＋ Nueva plegaria',my:'Mis plegarias',answered:'Peticiones atendidas',settings:'Configuración',
aboutTitle:'Acerca de Mis plegarias',
write:'Escribir una plegaria',back:'Volver',dictate:"Tocá el micrófono del teclado de tu teléfono y expresá tu plegaria en voz alta. Tu dispositivo convertirá tus palabras en texto. Podrás revisarlo, corregirlo y guardarlo. Mis plegarias guarda el texto, no tu voz.",dictateTitle:"También podés dictar tu plegaria",aboutDictate:"El dictado depende del teclado y de la configuración de tu dispositivo. Puede requerir conexión a Internet y el proveedor del teclado o del sistema puede procesar tu voz. Mis plegarias recibe y guarda únicamente el texto.",placeholder:'Escribí aquí tu plegaria...',save:'Guardar',cancel:'Cancelar',prayer:'Plegaria',
gratitude:'Agradecimiento',fontSizeLabel:"Tamaño de letra",gratitudePrompt:
'¿Querés añadir un agradecimiento? (Opcional)',edit:'Editar',mark:'Marcar atendida',unmark:'Marcar pendiente',delete:'Eliminar plegaria',language:'Idioma',privacy:'Versión de prueba: las plegarias se guardan en el almacenamiento local del navegador, sin cifrado adicional. No escribas información muy sensible hasta que incorporemos protección y respaldo.',offline:'La aplicación puede funcionar sin conexión después de cargarse por primera vez desde un sitio seguro.',invite:'Invitación opcional',channel:'Reflexiones y mensajes de esperanza: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visitar el canal de WhatsApp',noads:'Sin anuncios · Sin cuentas · Compartir solo si vos lo decidís',pending:'En oración',done:'Atendida',empty:'Todavía no hay plegarias aquí.',confirm:'¿Eliminar definitivamente esta plegaria?',unsaved:'¿Descartar los cambios sin guardar?'},
en:{share:"Share",sharePreview:"Message preview",shareConfirm:"I reviewed the text and want to share it",shareInvite:"Include invitation to My Prayers",shareSend:"Share now",shareCopied:"Message copied. Paste it where you want to share.",shareFail:"Unable to share the message.",name:'My Prayers',tagline:'A personal space to remember my prayers to God.',new:'＋ New prayer',my:'My prayers',answered:'Answered prayers',settings:'Settings',
aboutTitle:'About My Prayers',
write:'Write a prayer',back:'Back',dictate:"Tap the microphone on your phone keyboard and say your prayer aloud. Your device converts your words into text. You can review, edit and save it. Mis plegarias saves text, not your voice.",dictateTitle:"You can also dictate your prayer",aboutDictate:"Dictation depends on your keyboard and device settings. It may require an internet connection, and your keyboard or system provider may process your voice. Mis plegarias receives and saves only text.",placeholder:'Write your prayer here...',save:'Save',cancel:'Cancel',prayer:'Prayer',gratitude:'Gratitude',
fontSizeLabel:"Font size",
gratitudePrompt:'Would you like to add a note of thanks? (Optional)',edit:'Edit',mark:'Mark answered',unmark:'Mark pending',delete:'Delete prayer',language:'Language',privacy:'Test version: prayers are stored in your browser locally, without additional encryption. Avoid very sensitive information until protection and backups are added.',offline:'This app can work offline after its first load from a secure website.',invite:'Optional invitation',channel:'Reflections and messages of hope: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visit the WhatsApp channel',noads:'No ads · No accounts · Sharing only by choice',pending:'In prayer',done:'Answered',empty:'No prayers here yet.',confirm:'Permanently delete this prayer?',unsaved:'Discard unsaved changes?'},
pt:{share:"Compartilhar",sharePreview:"Prévia da mensagem",shareConfirm:"Revisei o texto e desejo compartilhá-lo",shareInvite:"Incluir convite para conhecer o aplicativo",shareSend:"Compartilhar agora",shareCopied:"Mensagem copiada. Cole onde desejar.",shareFail:"Não foi possível compartilhar.",name:'Minhas orações',tagline:'Um espaço pessoal para recordar meus pedidos a Deus.',new:'＋ Nova oração',my:'Minhas orações',answered:'Orações atendidas',settings:'Configurações',
aboutTitle:'Sobre Minhas Orações',
write:'Escrever uma oração',back:'Voltar',dictate:"Toque no microfone do teclado do celular e faça sua oração em voz alta. Seu dispositivo converterá suas palavras em texto. Você poderá revisar, corrigir e salvar. Mis plegarias salva o texto, não sua voz.",dictateTitle:"Você também pode ditar sua oração",aboutDictate:"O ditado depende do teclado e das configurações do dispositivo. Pode exigir internet, e o fornecedor do teclado ou do sistema pode processar sua voz. Mis plegarias recebe e salva apenas o texto.",placeholder:'Escreva sua oração aqui...',save:'Salvar',cancel:'Cancelar',prayer:'Oração',gratitude:'Gratidão',
fontSizeLabel:"Tamanho da letra",
gratitudePrompt:'Deseja acrescentar um agradecimento? (Opcional)',edit:'Editar',mark:'Marcar como atendida',unmark:'Marcar como pendente',delete:'Excluir oração',language:'Idioma',privacy:'Versão de teste: as orações ficam no armazenamento local do navegador, sem criptografia adicional. Evite dados muito sensíveis até adicionarmos proteção e backup.',offline:'O aplicativo pode funcionar offline após o primeiro acesso seguro.',invite:'Convite opcional',channel:'Reflexões e mensagens de esperança: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visitar o canal do WhatsApp',noads:'Sem anúncios · Sem contas · Sem compartilhar orações',pending:'Em oração',done:'Atendida',empty:'Ainda não há orações aqui.',confirm:'Excluir esta oração permanentemente?',unsaved:'Descartar alterações não salvas?'},
fr:{share:"Partager",sharePreview:"Aperçu du message",shareConfirm:"J’ai vérifié le texte et souhaite le partager",shareInvite:"Inclure une invitation à découvrir l’application",shareSend:"Partager maintenant",shareCopied:"Message copié. Collez-le où vous le souhaitez.",shareFail:"Impossible de partager le message.",name:'Mes prières',tagline:'Un espace personnel pour me souvenir de mes prières à Dieu.',new:'＋ Nouvelle prière',my:'Mes prières',answered:'Prières exaucées',settings:'Paramètres',
aboutTitle:'À propos de Mes Prières',
write:'Écrire une prière',back:'Retour',dictate:"Touchez le microphone du clavier de votre téléphone et exprimez votre prière à voix haute. Votre appareil convertira vos paroles en texte. Vous pourrez le relire, le corriger et l’enregistrer. Mis plegarias conserve le texte, pas votre voix.",dictateTitle:"Vous pouvez aussi dicter votre prière",aboutDictate:"La dictée dépend du clavier et des réglages de votre appareil. Elle peut nécessiter Internet et le fournisseur du clavier ou du système peut traiter votre voix. Mis plegarias reçoit et conserve uniquement le texte.",placeholder:'Écrivez votre prière ici...',save:'Enregistrer',cancel:'Annuler',prayer:'Prière',gratitude:'Remerciement',
fontSizeLabel:"Taille du texte",
gratitudePrompt:'Ajouter un remerciement ? (Facultatif)',edit:'Modifier',mark:'Marquer comme exaucée',unmark:'Marquer en attente',delete:'Supprimer la prière',language:'Langue',privacy:'Version de test : les prières sont conservées localement dans le navigateur, sans chiffrement supplémentaire. Évitez les données très sensibles avant la mise en place de protections et de sauvegardes.',offline:'Cette application peut fonctionner hors ligne après son premier chargement sécurisé.',invite:'Invitation facultative',channel:'Réflexions et messages d’espoir : El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visiter la chaîne WhatsApp',noads:'Sans publicité · Sans compte · Sans partage',pending:'En prière',done:'Exaucée',empty:'Aucune prière pour le moment.',confirm:'Supprimer définitivement cette prière ?',unsaved:'Ignorer les modifications non enregistrées ?'},
it:{share:"Condividi",sharePreview:"Anteprima del messaggio",shareConfirm:"Ho verificato il testo e desidero condividerlo",shareInvite:"Includi invito a conoscere l’app",shareSend:"Condividi ora",shareCopied:"Messaggio copiato. Incollalo dove vuoi.",shareFail:"Impossibile condividere il messaggio.",name:'Le mie preghiere',tagline:'Uno spazio personale per ricordare le mie preghiere a Dio.',new:'＋ Nuova preghiera',my:'Le mie preghiere',answered:'Preghiere esaudite',settings:'Impostazioni',
aboutTitle:'Informazioni su Le Mie Preghiere',
write:'Scrivi una preghiera',back:'Indietro',dictate:"Tocca il microfono della tastiera del telefono e pronuncia la tua preghiera ad alta voce. Il dispositivo convertirà le tue parole in testo. Potrai rileggerlo, correggerlo e salvarlo. Mis plegarias salva il testo, non la tua voce.",dictateTitle:"Puoi anche dettare la tua preghiera",aboutDictate:"La dettatura dipende dalla tastiera e dalle impostazioni del dispositivo. Può richiedere Internet e il fornitore della tastiera o del sistema può elaborare la tua voce. Mis plegarias riceve e salva solo il testo.",placeholder:'Scrivi qui la tua preghiera...',save:'Salva',cancel:'Annulla',prayer:'Preghiera',gratitude:'Ringraziamento',
fontSizeLabel:"Dimensione del testo",
gratitudePrompt:'Vuoi aggiungere un ringraziamento? (Facoltativo)',edit:'Modifica',mark:'Segna come esaudita',unmark:'Segna come in attesa',delete:'Elimina preghiera',language:'Lingua',privacy:'Versione di prova: le preghiere sono memorizzate localmente nel browser, senza crittografia aggiuntiva. Evita dati molto sensibili finché non aggiungeremo protezione e backup.',offline:'L’app può funzionare offline dopo il primo caricamento sicuro.',invite:'Invito facoltativo',channel:'Riflessioni e messaggi di speranza: El pastor terrenal que continúa (WhatsApp).',channelOpen:'Visita il canale WhatsApp',noads:'Senza pubblicità · Senza account · Senza condivisione',pending:'In preghiera',done:'Esaudita',empty:'Non ci sono ancora preghiere.',confirm:'Eliminare definitivamente questa preghiera?',unsaved:'Ignorare le modifiche non salvate?'},
de:{share:"Teilen",sharePreview:"Nachrichtenvorschau",shareConfirm:"Ich habe den Text geprüft und möchte ihn teilen",shareInvite:"Einladung zur App hinzufügen",shareSend:"Jetzt teilen",shareCopied:"Nachricht kopiert. Füge sie am gewünschten Ort ein.",shareFail:"Teilen nicht möglich.",name:'Meine Gebete',tagline:'Ein persönlicher Ort, um mich an meine Gebete zu Gott zu erinnern.',new:'＋ Neues Gebet',my:'Meine Gebete',answered:'Erhörte Gebete',settings:'Einstellungen',
aboutTitle:'Über Meine Gebete',
write:'Gebet schreiben',back:'Zurück',dictate:"Tippe auf das Mikrofon der Handytastatur und sprich dein Gebet laut aus. Dein Gerät wandelt deine Worte in Text um. Du kannst ihn prüfen, korrigieren und speichern. Mis plegarias speichert den Text, nicht deine Stimme.",dictateTitle:"Du kannst dein Gebet auch diktieren",aboutDictate:"Die Diktierfunktion hängt von der Tastatur und den Geräteeinstellungen ab. Sie kann Internet erfordern; der Tastatur- oder Systemanbieter kann deine Stimme verarbeiten. Mis plegarias empfängt und speichert nur Text.",placeholder:'Schreibe hier dein Gebet...',save:'Speichern',cancel:'Abbrechen',prayer:'Gebet',gratitude:'Dankbarkeit',
fontSizeLabel:"Schriftgröße",
gratitudePrompt:'Möchtest du einen Dank hinzufügen? (Optional)',edit:'Bearbeiten',mark:'Als erhört markieren',unmark:'Als offen markieren',delete:'Gebet löschen',language:'Sprache',privacy:'Testversion: Gebete werden lokal im Browser ohne zusätzliche Verschlüsselung gespeichert. Vermeide sehr sensible Daten, bis Schutz und Sicherungen ergänzt wurden.',offline:'Die App kann nach dem ersten sicheren Laden offline funktionieren.',invite:'Freiwillige Einladung',channel:'Gedanken und Hoffnungsbotschaften: El pastor terrenal que continúa (WhatsApp).',channelOpen:'WhatsApp-Kanal besuchen',noads:'Keine Werbung · Keine Konten · Kein Teilen',pending:'Im Gebet',done:'Erhört',empty:'Hier sind noch keine Gebete.',confirm:'Dieses Gebet endgültig löschen?',unsaved:'Ungespeicherte Änderungen verwerfen?'}};
const aboutTranslations = {
  es: {
    aboutSubtitle: "Un espacio personal de oración",
    aboutIntro: "Mis plegarias fue creada para ayudarte a registrar tus peticiones a Dios, recordar sus respuestas y conservar los motivos de gratitud que surgen a lo largo de tu vida.",
    aboutPurpose: "Su propósito es fortalecer la vida de oración, cultivar la memoria espiritual y reconocer la fidelidad de Dios en las experiencias cotidianas.",
    aboutPrivacyTitle: "Privacidad y confidencialidad",
    aboutPrivacy: "Tus plegarias y agradecimientos se almacenan exclusivamente en este dispositivo. La aplicación no requiere crear una cuenta ni envía el contenido de tus oraciones a servidores externos.",
    aboutImportant: "Importante:",
    aboutWarning: "Los registros podrían perderse si se eliminan los datos del navegador o se restablece el dispositivo. La protección de acceso mediante reconocimiento facial está pendiente de implementación.",
    aboutAuthorTitle: "Autoría y derechos",
    aboutAuthor: "Conocido como «El pastor terrenal que continúa»",
    aboutRights: "Todos los derechos reservados.",
    aboutLegal: "Queda prohibida la reproducción, modificación o distribución no autorizada de esta aplicación, salvo las excepciones previstas por la ley."
  },
  en: {
    aboutSubtitle: "A personal space for prayer",
    aboutIntro: "My Prayers was created to help you record your requests to God, remember His answers and preserve the reasons for gratitude throughout your life.",
    aboutPurpose: "Its purpose is to strengthen your prayer life, cultivate spiritual memory and recognize God's faithfulness in everyday experiences.",
    aboutPrivacyTitle: "Privacy and confidentiality",
    aboutPrivacy: "Your prayers and expressions of gratitude are stored exclusively on this device. No account is required, and the app does not send your prayers to external servers.",
    aboutImportant: "Important:",
    aboutWarning: "Records may be lost if browser data is deleted or the device is reset. Facial recognition access protection has not yet been implemented.",
    aboutAuthorTitle: "Authorship and rights",
    aboutAuthor: "Known as «El pastor terrenal que continúa»",
    aboutRights: "All rights reserved.",
    aboutLegal: "Unauthorized reproduction, modification or distribution of this application is prohibited, except as permitted by law."
  },
  pt: {
    aboutSubtitle: "Um espaço pessoal de oração",
    aboutIntro: "Minhas Orações foi criado para ajudar você a registrar seus pedidos a Deus, recordar Suas respostas e conservar os motivos de gratidão ao longo da vida.",
    aboutPurpose: "Seu propósito é fortalecer a vida de oração, cultivar a memória espiritual e reconhecer a fidelidade de Deus nas experiências cotidianas.",
    aboutPrivacyTitle: "Privacidade e confidencialidade",
    aboutPrivacy: "Suas orações e agradecimentos são armazenados exclusivamente neste dispositivo. O aplicativo não exige uma conta nem envia suas orações a servidores externos.",
    aboutImportant: "Importante:",
    aboutWarning: "Os registros podem ser perdidos se os dados do navegador forem apagados ou o dispositivo for redefinido. A proteção por reconhecimento facial ainda não foi implementada.",
    aboutAuthorTitle: "Autoria e direitos",
    aboutAuthor: "Conhecido como «El pastor terrenal que continúa»",
    aboutRights: "Todos os direitos reservados.",
    aboutLegal: "É proibida a reprodução, modificação ou distribuição não autorizada deste aplicativo, salvo as exceções previstas em lei."
  },
  fr: {
    aboutSubtitle: "Un espace personnel de prière",
    aboutIntro: "Mes Prières a été créé pour vous aider à noter vos demandes à Dieu, à vous souvenir de Ses réponses et à conserver vos motifs de gratitude tout au long de votre vie.",
    aboutPurpose: "Son objectif est de fortifier la vie de prière, de cultiver la mémoire spirituelle et de reconnaître la fidélité de Dieu au quotidien.",
    aboutPrivacyTitle: "Vie privée et confidentialité",
    aboutPrivacy: "Vos prières et remerciements sont conservés exclusivement sur cet appareil. Aucun compte n’est nécessaire et vos prières ne sont pas envoyées à des serveurs externes.",
    aboutImportant: "Important :",
    aboutWarning: "Les données peuvent être perdues si celles du navigateur sont effacées ou si l’appareil est réinitialisé. La protection par reconnaissance faciale n’est pas encore disponible.",
    aboutAuthorTitle: "Auteur et droits",
    aboutAuthor: "Connu sous le nom de «El pastor terrenal que continúa»",
    aboutRights: "Tous droits réservés.",
    aboutLegal: "Toute reproduction, modification ou distribution non autorisée de cette application est interdite, sauf exceptions prévues par la loi."
  },
  it: {
    aboutSubtitle: "Uno spazio personale di preghiera",
    aboutIntro: "Le mie preghiere è stata creata per aiutarti a registrare le tue richieste a Dio, ricordare le Sue risposte e conservare i motivi di gratitudine nel corso della vita.",
    aboutPurpose: "Il suo scopo è rafforzare la vita di preghiera, coltivare la memoria spirituale e riconoscere la fedeltà di Dio nella vita quotidiana.",
    aboutPrivacyTitle: "Privacy e riservatezza",
    aboutPrivacy: "Le tue preghiere e i tuoi ringraziamenti sono conservati esclusivamente su questo dispositivo. Non è necessario un account e le preghiere non vengono inviate a server esterni.",
    aboutImportant: "Importante:",
    aboutWarning: "I dati potrebbero andare persi se vengono cancellati i dati del browser o ripristinato il dispositivo. La protezione tramite riconoscimento facciale non è ancora disponibile.",
    aboutAuthorTitle: "Autore e diritti",
    aboutAuthor: "Conosciuto come «El pastor terrenal que continúa»",
    aboutRights: "Tutti i diritti riservati.",
    aboutLegal: "È vietata la riproduzione, modifica o distribuzione non autorizzata di questa applicazione, salvo le eccezioni previste dalla legge."
  },
  de: {
    aboutSubtitle: "Ein persönlicher Raum für Gebet",
    aboutIntro: "Meine Gebete wurde entwickelt, um dir zu helfen, deine Bitten an Gott festzuhalten, dich an Seine Antworten zu erinnern und Gründe zur Dankbarkeit zu bewahren.",
    aboutPurpose: "Die App soll das Gebetsleben stärken, das geistliche Gedächtnis fördern und Gottes Treue im Alltag bewusst machen.",
    aboutPrivacyTitle: "Datenschutz und Vertraulichkeit",
    aboutPrivacy: "Deine Gebete und Danksagungen werden ausschließlich auf diesem Gerät gespeichert. Ein Benutzerkonto ist nicht erforderlich. Die Gebete werden nicht an externe Server übertragen.",
    aboutImportant: "Wichtig:",
    aboutWarning: "Beim Löschen der Browserdaten oder Zurücksetzen des Geräts können die Einträge verloren gehen. Der Zugangsschutz durch Gesichtserkennung ist noch nicht verfügbar.",
    aboutAuthorTitle: "Urheberschaft und Rechte",
    aboutAuthor: "Bekannt als «El pastor terrenal que continúa»",
    aboutRights: "Alle Rechte vorbehalten.",
    aboutLegal: "Die unbefugte Vervielfältigung, Änderung oder Verbreitung dieser Anwendung ist untersagt, außer in gesetzlich vorgesehenen Fällen."
  }
};

Object.keys(aboutTranslations).forEach(code => {
  Object.assign(dict[code], aboutTranslations[code]);
});
const homeTranslations = {
  es: {
    answeredDesc: "Recuerda las respuestas de Dios a tus plegarias.",
    gratitudesTitle: "Agradecimientos espontáneos",
    gratitudesDesc: "Agradece a Dios por las bendiciones recibidas, aun sin haberlas pedido."
  },
  en: {
    answeredDesc: "Remember God's answers to your prayers.",
    gratitudesTitle: "Spontaneous thanksgiving",
    gratitudesDesc: "Thank God for the blessings received, even without asking for them."
  },
  pt: {
    answeredDesc: "Lembre-se das respostas de Deus às suas orações.",
    gratitudesTitle: "Agradecimentos espontâneos",
    gratitudesDesc: "Agradeça a Deus pelas bênçãos recebidas, mesmo sem tê-las pedido."
  },
  fr: {
    answeredDesc: "Souvenez-vous des réponses de Dieu à vos prières.",
    gratitudesTitle: "Remerciements spontanés",
    gratitudesDesc: "Remerciez Dieu pour les bénédictions reçues, même sans les avoir demandées."
  },
  it: {
    answeredDesc: "Ricorda le risposte di Dio alle tue preghiere.",
    gratitudesTitle: "Ringraziamenti spontanei",
    gratitudesDesc: "Ringrazia Dio per le benedizioni ricevute, anche senza averle chieste."
  },
  de: {
    answeredDesc: "Erinnere dich an Gottes Antworten auf deine Gebete.",
    gratitudesTitle: "Spontane Danksagungen",
    gratitudesDesc: "Danke Gott für die empfangenen Segnungen, auch wenn du nicht darum gebeten hast."
  }
};

Object.keys(homeTranslations).forEach(code => {
  Object.assign(dict[code], homeTranslations[code]);
});let gratitudes = [];
const gratitudeTranslations = {
  es: {
    gratitudeTitleLabel: "Título",
    gratitudeTitlePlaceholder: "Motivo de gratitud",
    gratitudeDateLabel: "Fecha",
    gratitudeTextLabel: "Mi agradecimiento a Dios",
    gratitudeTextPlaceholder: "Hoy quiero agradecer a Dios por...",
    gratitudeSave: "Guardar agradecimiento",
    gratitudeView: "Ver mis agradecimientos",
    gratitudeListTitle: "Mis agradecimientos"
  },
  en: {
    gratitudeTitleLabel: "Title",
    gratitudeTitlePlaceholder: "Reason for gratitude",
    gratitudeDateLabel: "Date",
    gratitudeTextLabel: "My gratitude to God",
    gratitudeTextPlaceholder: "Today I want to thank God for...",
    gratitudeSave: "Save thanksgiving",
    gratitudeView: "View my thanksgivings",
    gratitudeListTitle: "My thanksgivings"
  },
  pt: {
    gratitudeTitleLabel: "Título",
    gratitudeTitlePlaceholder: "Motivo de gratidão",
    gratitudeDateLabel: "Data",
    gratitudeTextLabel: "Minha gratidão a Deus",
    gratitudeTextPlaceholder: "Hoje quero agradecer a Deus por...",
    gratitudeSave: "Salvar agradecimento",
    gratitudeView: "Ver meus agradecimentos",
    gratitudeListTitle: "Meus agradecimentos"
  },
  fr: {
    gratitudeTitleLabel: "Titre",
    gratitudeTitlePlaceholder: "Motif de gratitude",
    gratitudeDateLabel: "Date",
    gratitudeTextLabel: "Ma gratitude envers Dieu",
    gratitudeTextPlaceholder: "Aujourd’hui, je remercie Dieu pour...",
    gratitudeSave: "Enregistrer le remerciement",
    gratitudeView: "Voir mes remerciements",
    gratitudeListTitle: "Mes remerciements"
  },
  it: {
    gratitudeTitleLabel: "Titolo",
    gratitudeTitlePlaceholder: "Motivo di gratitudine",
    gratitudeDateLabel: "Data",
    gratitudeTextLabel: "La mia gratitudine a Dio",
    gratitudeTextPlaceholder: "Oggi voglio ringraziare Dio per...",
    gratitudeSave: "Salva ringraziamento",
    gratitudeView: "Vedi i miei ringraziamenti",
    gratitudeListTitle: "I miei ringraziamenti"
  },
  de: {
    gratitudeTitleLabel: "Titel",
    gratitudeTitlePlaceholder: "Grund zur Dankbarkeit",
    gratitudeDateLabel: "Datum",
    gratitudeTextLabel: "Mein Dank an Gott",
    gratitudeTextPlaceholder: "Heute möchte ich Gott danken für...",
    gratitudeSave: "Danksagung speichern",
    gratitudeView: "Meine Danksagungen ansehen",
    gratitudeListTitle: "Meine Danksagungen"
  }
};

Object.keys(gratitudeTranslations).forEach(code => {
  Object.assign(dict[code], gratitudeTranslations[code]);
});
dict.es.viewAllFull = "Ver todas completas";
const messageTranslations = {
  es: {
    gratitudeRequired: "Completá el título, la fecha y el agradecimiento.",
    gratitudeSaved: "Agradecimiento guardado correctamente.",
    gratitudeError: "No se pudo guardar el agradecimiento.",
    gratitudeExit: "¿Salir sin guardar el agradecimiento?",
    storageError: "No se pudo guardar. Revisá el espacio disponible."
  },
  en: {
    gratitudeRequired: "Please complete the title, date and thanksgiving.",
    gratitudeSaved: "Thanksgiving saved successfully.",
    gratitudeError: "Unable to save the thanksgiving.",
    gratitudeExit: "Exit without saving your thanksgiving?",
    storageError: "Unable to save. Check the available storage space."
  },
  pt: {
    gratitudeRequired: "Preencha o título, a data e o agradecimento.",
    gratitudeSaved: "Agradecimento salvo com sucesso.",
    gratitudeError: "Não foi possível salvar o agradecimento.",
    gratitudeExit: "Sair sem salvar o agradecimento?",
    storageError: "Não foi possível salvar. Verifique o espaço disponível."
  },
  fr: {
    gratitudeRequired: "Veuillez renseigner le titre, la date et le remerciement.",
    gratitudeSaved: "Remerciement enregistré avec succès.",
    gratitudeError: "Impossible d’enregistrer le remerciement.",
    gratitudeExit: "Quitter sans enregistrer le remerciement ?",
    storageError: "Impossible d’enregistrer. Vérifiez l’espace disponible."
  },
  it: {
    gratitudeRequired: "Completa il titolo, la data e il ringraziamento.",
    gratitudeSaved: "Ringraziamento salvato correttamente.",
    gratitudeError: "Impossibile salvare il ringraziamento.",
    gratitudeExit: "Uscire senza salvare il ringraziamento?",
    storageError: "Impossibile salvare. Controlla lo spazio disponibile."
  },
  de: {
    gratitudeRequired: "Bitte Titel, Datum und Danksagung eingeben.",
    gratitudeSaved: "Danksagung erfolgreich gespeichert.",
    gratitudeError: "Die Danksagung konnte nicht gespeichert werden.",
    gratitudeExit: "Ohne Speichern der Danksagung verlassen?",
    storageError: "Speichern nicht möglich. Prüfe den verfügbaren Speicherplatz."
  }
};

Object.keys(messageTranslations).forEach(code => {
  Object.assign(dict[code], messageTranslations[code]);
});
dict.en.viewAllFull = "View all full prayers";
dict.pt.viewAllFull = "Ver todas na íntegra";
dict.fr.viewAllFull = "Voir toutes les prières en entier";
dict.it.viewAllFull = "Leggi tutte le preghiere per intero";
dict.de.viewAllFull = "Alle Gebete vollständig anzeigen";let gratitudeEditingId = null;
async function guardarAgradecimiento() {
  if (!pilotSession || pilotBusy) return;
  const titulo = document.getElementById('gratitudeTitle').value.trim();
  const fecha = document.getElementById('gratitudeDate').value;
  const texto = document.getElementById('gratitudeText').value.trim();

  if (!titulo || !fecha || !texto) {
    alert(t('gratitudeRequired'));
    return;
  }

const anterior = gratitudes.find(g => g.id === gratitudeEditingId);

const registro = {
  id: anterior ? anterior.id : crypto.randomUUID(),
  created: anterior
    ? (anterior.created || Number(anterior.id) || Date.now())
    : Date.now(),
  title: titulo,
  date: fecha,
  text: texto
};

const actualizadas = anterior
  ? gratitudes.map(g => g.id === gratitudeEditingId ? registro : g)
  : [...gratitudes, registro];

  try {
    await pilotCommit(entries, actualizadas);
gratitudeEditingId = null;
   actualizarModoAgradecimiento();
   alert(t('gratitudeSaved'));
    
document.getElementById('gratitudeTitle').value = '';

document.getElementById('gratitudeText').value = '';

  } catch (error) {
 alert(t('gratitudeError'));
  }
}

document.getElementById('saveGratitude').addEventListener('click', guardarAgradecimiento);

document.getElementById('gratitudes').addEventListener('click', () => {
  show('gratitudeEditor');
});

document.querySelector('#gratitudeEditor [data-back]').addEventListener('click', (event) => {
  event.stopImmediatePropagation();
  const titulo = document.getElementById('gratitudeTitle').value.trim();
  const texto = document.getElementById('gratitudeText').value.trim();

 if ((titulo || texto) && !confirm(t('gratitudeExit'))) {
    return;
  }
gratitudeEditingId = null;
document.getElementById('gratitudeTitle').value = '';
document.getElementById('gratitudeText').value = '';
  show('home');
});

function mostrarAgradecimientos() {
  const contenedor = document.getElementById('gratitudeItems');
  contenedor.replaceChildren();

const ordenados = [...gratitudes].sort((a, b) =>
  b.date.localeCompare(a.date) ||
  (b.created || Number(b.id) || 0) -
  (a.created || Number(a.id) || 0)
);


ordenados.forEach(agradecimiento => {
  const tarjeta = document.createElement('div');
  tarjeta.className = 'card';

  const titulo = document.createElement('h3');
  titulo.textContent = agradecimiento.title;

  const fecha = document.createElement('p');
 fecha.textContent = new Date(agradecimiento.date + 'T00:00:00').toLocaleDateString(lang, {
  day: 'numeric',
  month: 'long',
  year: 'numeric'
});
const momento = agradecimiento.created || Number(agradecimiento.id);

if (Number.isFinite(momento) && momento > 0) {
  fecha.textContent += ' · ' + new Date(momento).toLocaleTimeString(lang, {
    hour: '2-digit',
    minute: '2-digit'
  });
}
  const texto = document.createElement('p');
  texto.textContent = agradecimiento.text;
  texto.style.whiteSpace = 'pre-wrap';

  const acciones = document.createElement('div');
acciones.className = 'row';
acciones.style.marginTop = '12px';

const botonEditar = document.createElement('button');
botonEditar.className = 'btn small';
botonEditar.textContent = t('edit');
botonEditar.onclick = () => editarAgradecimiento(agradecimiento.id);

const botonEliminar = document.createElement('button');
botonEliminar.className = 'btn small danger';
botonEliminar.textContent = t('gratitudeDelete');
botonEliminar.onclick = () => eliminarAgradecimiento(agradecimiento.id);

acciones.append(botonEditar, botonEliminar);

tarjeta.append(titulo, fecha, texto, acciones);
  contenedor.appendChild(tarjeta);
});
}
function editarAgradecimiento(id) {
  const registro = gratitudes.find(g => g.id === id);
  if (!registro) return;

  gratitudeEditingId = id;

  $('gratitudeTitle').value = registro.title;
  $('gratitudeText').value = registro.text;

  const partes = registro.date.split('-');
  $('gratitudeYear').value = Number(partes[0]);
  $('gratitudeMonth').value = Number(partes[1]);

  actualizarCalendario();

  $('gratitudeDay').value = Number(partes[2]);

  actualizarCalendario();

  show('gratitudeEditor');
}
async function eliminarAgradecimiento(id) {
  if (!pilotSession || pilotBusy) return;
  if (!confirm(t('gratitudeDeleteConfirm'))) return;

  const actualizadas = gratitudes.filter(g => g.id !== id);

  try {
    await pilotCommit(entries, actualizadas);

    if (gratitudeEditingId === id) {
      gratitudeEditingId = null;
      $('gratitudeTitle').value = '';
      $('gratitudeText').value = '';
    }

    mostrarAgradecimientos();
  } catch (error) {
    alert(t('gratitudeError'));
  }
}
const gratitudeActionTranslations = {
  es: {
    gratitudeDelete: "Eliminar",
    gratitudeDeleteConfirm: "¿Eliminar definitivamente este agradecimiento?"
  },
  en: {
    gratitudeDelete: "Delete",
    gratitudeDeleteConfirm: "Permanently delete this thanksgiving?"
  },
  pt: {
    gratitudeDelete: "Excluir",
    gratitudeDeleteConfirm: "Excluir definitivamente este agradecimento?"
  },
  fr: {
    gratitudeDelete: "Supprimer",
    gratitudeDeleteConfirm: "Supprimer définitivement ce remerciement ?"
  },
  it: {
    gratitudeDelete: "Elimina",
    gratitudeDeleteConfirm: "Eliminare definitivamente questo ringraziamento?"
  },
  de: {
    gratitudeDelete: "Löschen",
    gratitudeDeleteConfirm: "Diese Danksagung endgültig löschen?"
  }
};

Object.keys(gratitudeActionTranslations).forEach(code => {
  Object.assign(dict[code], gratitudeActionTranslations[code]);
});
document.getElementById('viewGratitudes').addEventListener('click', () => {
  mostrarAgradecimientos();
  show('gratitudeList');
});

document.getElementById('backGratitudes').addEventListener('click', () => {
  show('gratitudeEditor');
});

const $=id=>document.getElementById(id);let preference=pilotPrefs.getItem('mp-language')||'auto';if(!['auto','es','en','pt','fr','it','de'].includes(preference))preference='es';let lang='es';let entries=[];let page='home',editing=null,selected=null,filter='all',original='';
function language(){const detected=(navigator.languages||[navigator.language||'es']).map(x=>x.split('-')[0]);return preference==='auto'?(detected.find(x=>dict[x])||'es'):preference}
function t(k){return dict[lang][k]||dict.es[k]||k}
const taglineLines={
  es:["Mis peticiones y","agradecimientos a Dios."],
  en:["My requests and","thanks to God."],
  pt:["Meus pedidos e","agradecimentos a Deus."],
  fr:["Mes demandes et","mes remerciements à Dieu."],
  it:["Le mie richieste e","i miei ringraziamenti a Dio."],
  de:["Meine Bitten und","mein Dank an Gott."]
};
function translate(){lang=language();document.documentElement.lang=lang;const lines=taglineLines[lang]||taglineLines.es;$('taglineFirst').textContent=lines[0];$('taglineSecond').textContent=lines[1];document.querySelectorAll('[data-i]').forEach(el=>el.textContent=t(el.dataset.i));document.querySelectorAll('[data-placeholder]').forEach(el=>el.placeholder=t(el.dataset.placeholder));$('language').value=preference;document.title=t('name');if(page==='listing')renderList();if(page==='detail')renderDetail()}
function show(next){page=next;document.querySelectorAll('main section').forEach(s=>s.classList.toggle('hidden',s.id!==next));window.scrollTo(0,0)}
function startEditor(id=null){editing=id;const entry=entries.find(x=>x.id===id);original=entry?.text||'';$('body').value=original;show('editor');$('body').focus()}
function list(which){filter=which;renderList();show('listing')}
function renderList(){const target=$('items');target.replaceChildren();$('listTitle').textContent=filter==='answered'?t('answered'):t('my');const filtered=entries.filter(x=>filter!=='answered'||x.answered).sort((a,b)=>b.created-a.created);if(!filtered.length){const p=document.createElement('p');p.className='muted';p.textContent=t('empty');target.append(p);return}for(const e of filtered){const b=document.createElement('button');b.className='card entry';const date=document.createElement('div');date.className='muted';date.textContent=new Date(e.created).toLocaleDateString(lang);const status=document.createElement('span');status.className='pill';status.textContent=e.answered?t('done'):t('pending');const p=document.createElement('p');p.textContent=e.text;b.append(date,status,p);b.onclick=()=>{selected=e.id;renderDetail();show('detail')};target.append(b)}}

function verTodasLasPlegarias() {
  const contenedor = document.getElementById('items');
  contenedor.replaceChildren();

  const ordenadas = entries.filter(x => filter !== 'answered' || x.answered).sort(
    (a, b) => new Date(b.created) - new Date(a.created)
  );

  ordenadas.forEach(plegaria => {
    const tarjeta = document.createElement('div');
    tarjeta.className = 'card';

    const titulo = document.createElement('h3');
    titulo.textContent = plegaria.name || t('prayer');

    const texto = document.createElement('p');
    texto.textContent = plegaria.text || '';
    texto.style.whiteSpace = 'pre-wrap';

    tarjeta.append(titulo, texto);
    contenedor.appendChild(tarjeta);
  });

  show('listing');
}

document.getElementById('verTodas').addEventListener('click', verTodasLasPlegarias);

function renderDetail(){const e=entries.find(x=>x.id===selected);if(!e)return list('all');$('detailDate').textContent=new Date(e.created).toLocaleDateString(lang);$('detailStatus').textContent=e.answered?t('done'):t('pending');$('detailText').textContent=e.text;$('toggle').textContent=e.answered?t('unmark'):t('mark');$('detailThanks').classList.toggle('hidden',!e.thanks);$('thanksText').textContent=e.thanks||'';$('thanksForm').classList.toggle('hidden',!e.answered);$('thanksInput').value=e.thanks||''}
function back(){if(page==='editor'&&$('body').value!==original&&!confirm(t('unsaved')))return;show('home')}
$('new').onclick=()=>startEditor();
$('all').onclick=()=>list('all'); $('answered').onclick=()=>list('answered');
$('settings').onclick=()=>show('preferences');
document.querySelectorAll('[data-back]').forEach(x=>x.onclick=back);
$('language').onchange=e=>{preference=e.target.value;pilotPrefs.setItem('mp-language',preference);translate()};
$('save').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;
  const text=$('body').value.trim();if(!text)return;
  const next=structuredClone(entries);
  if(editing){const e=next.find(x=>x.id===editing);if(!e)return;e.text=text;}
  else next.push({id:crypto.randomUUID(),text,created:Date.now(),answered:false,thanks:''});
  try{await pilotCommit(next,gratitudes);editing=null;list('all');}catch{alert(t('storageError'));}
};
$('backList').onclick=()=>list(filter);$('edit').onclick=()=>startEditor(selected);
$('toggle').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;const next=structuredClone(entries),e=next.find(x=>x.id===selected);if(!e)return;e.answered=!e.answered;
  try{await pilotCommit(next,gratitudes);renderDetail();}catch{alert(t('storageError'));}
};
$('saveThanks').onclick=async()=>{
  if(!pilotSession||pilotBusy)return;const next=structuredClone(entries),e=next.find(x=>x.id===selected);if(!e)return;e.thanks=$('thanksInput').value.trim();
  try{await pilotCommit(next,gratitudes);renderDetail();}catch{alert(t('storageError'));}
};
$('delete').onclick=async()=>{
  if(!pilotSession||pilotBusy||!confirm(t('confirm')))return;
  try{await pilotCommit(entries.filter(x=>x.id!==selected),gratitudes);selected=null;list(filter);}catch{alert(t('storageError'));}
};
translate();
document.getElementById('settings').before(document.getElementById('gratitudes'));
function actualizarCalendario() {
  const dia = $('gratitudeDay');
  const mes = $('gratitudeMonth');
  const anio = $('gratitudeYear');
  const fecha = $('gratitudeDate');

  if (!dia || !mes || !anio || !fecha) return;

  const hoy = new Date();
  const d = Number(dia.value) || hoy.getDate();
  const m = Number(mes.value) || hoy.getMonth() + 1;
  const a = Number(anio.value) || Math.max(2020,Math.min(2050,hoy.getFullYear()));

  const etiquetas = {
    es: ['Día', 'Mes', 'Año'],
    en: ['Day', 'Month', 'Year'],
    pt: ['Dia', 'Mês', 'Ano'],
    fr: ['Jour', 'Mois', 'Année'],
    it: ['Giorno', 'Mese', 'Anno'],
    de: ['Tag', 'Monat', 'Jahr']
  };

  const nombres = etiquetas[lang] || etiquetas.es;
  dia.setAttribute('aria-label', nombres[0]);
  mes.setAttribute('aria-label', nombres[1]);
  anio.setAttribute('aria-label', nombres[2]);

  mes.replaceChildren();
  anio.replaceChildren();
  dia.replaceChildren();

  for (let i = 1; i <= 12; i++) {
    const nombre = new Intl.DateTimeFormat(lang, {
      month: 'long'
    }).format(new Date(2026, i - 1, 1));

    mes.add(new Option(nombre, i));
  }

for (let i = 2050; i >= 2020; i--) {
    anio.add(new Option(i, i));
  }

  mes.value = m;
  anio.value = a;

  const maximo = new Date(a, m, 0).getDate();

  for (let i = 1; i <= maximo; i++) {
    dia.add(new Option(i, i));
  }

  dia.value = Math.min(d, maximo);

  fecha.value =
    anio.value + '-' +
    mes.value.padStart(2, '0') + '-' +
    dia.value.padStart(2, '0');

  dia.onchange = actualizarCalendario;
  mes.onchange = actualizarCalendario;
  anio.onchange = actualizarCalendario;
}

const translateAntesCalendario = translate;

translate = function() {
  translateAntesCalendario();
  actualizarCalendario();
};

$('gratitudes').addEventListener(
  'click', actualizarCalendario
);

actualizarCalendario();
const editModeTranslations = {
  es: ["Editar agradecimiento", "Guardar cambios", "Cancelar edición"],
  en: ["Edit thanksgiving", "Save changes", "Cancel editing"],
  pt: ["Editar agradecimento", "Salvar alterações", "Cancelar edição"],
  fr: ["Modifier le remerciement", "Enregistrer les modifications", "Annuler la modification"],
  it: ["Modifica ringraziamento", "Salva modifiche", "Annulla modifica"],
  de: ["Danksagung bearbeiten", "Änderungen speichern", "Bearbeitung abbrechen"]
};

function actualizarModoAgradecimiento() {
  const editando = gratitudeEditingId !== null;
  const textos = editModeTranslations[lang] || editModeTranslations.es;
  const encabezado = document.querySelector('#gratitudeEditor h2');

  encabezado.textContent = editando
    ? textos[0] : t('gratitudesTitle');

  $('saveGratitude').textContent = editando
    ? textos[1] : t('gratitudeSave');

  const cancelar = $('cancelGratitudeEdit');

  if (cancelar) {
    cancelar.textContent = textos[2];
    cancelar.classList.toggle('hidden', !editando);
  }

  $('viewGratitudes').classList.toggle('hidden', editando);
}

const editarOriginal = editarAgradecimiento;

editarAgradecimiento = function(id) {
  editarOriginal(id);
  actualizarModoAgradecimiento();
};

$('cancelGratitudeEdit')?.addEventListener('click', () => {
  const registro = gratitudes.find(g => g.id === gratitudeEditingId);

  const cambios = registro && (
    $('gratitudeTitle').value !== registro.title ||
    $('gratitudeText').value !== registro.text ||
    $('gratitudeDate').value !== registro.date
  );

  if (cambios && !confirm(t('gratitudeExit'))) return;

  gratitudeEditingId = null;
  $('gratitudeTitle').value = '';
  $('gratitudeText').value = '';

  actualizarModoAgradecimiento();
  mostrarAgradecimientos();
  show('gratitudeList');
});



$('gratitudes').addEventListener('click', actualizarModoAgradecimiento);

document.querySelector('#gratitudeEditor [data-back]')
  .addEventListener('click', () => {
    setTimeout(actualizarModoAgradecimiento, 0);
  }, true);

const translateAntesModoEdicion = translate;

translate = function() {
  translateAntesModoEdicion();
  actualizarModoAgradecimiento();
};

actualizarModoAgradecimiento();


;

'use strict';
const sec270Words={"es": {"sec270_0": "Espacio personal de oración", "sec270_1": "Privacidad local.", "sec270_2": "Tus registros se protegen en este dispositivo. Conservá tu contraseña y el código de recuperación.", "sec270_3": "Comprobando almacenamiento…", "sec270_4": "Crear bóveda cifrada", "sec270_5": "Elegí una contraseña de al menos 12 caracteres.", "sec270_6": "Contraseña de la bóveda", "sec270_7": "Confirmar contraseña", "sec270_8": "Crear bóveda", "sec270_9": "Código de recuperación", "sec270_10": "Guardá el código fuera de la aplicación antes de continuar.", "sec270_11": "Mis plegarias · Tarjeta de recuperación", "sec270_12": "Guardá este código en un lugar privado, separado del dispositivo. Permite recuperar la bóveda si olvidás la contraseña. No lo compartas.", "sec270_13": "Imprimir tarjeta", "sec270_14": "Guardar tarjeta (texto sin cifrar)", "sec270_15": "Si guardás el archivo, cualquiera que tenga acceso a él podrá leer el código. No lo guardes en una carpeta compartida ni sincronizada.", "sec270_16": "Volvé a introducir el código de recuperación", "sec270_17": "Confirmar y cerrar bóveda", "sec270_18": "Acceso protegido", "sec270_19": "Desbloquear", "sec270_20": "Olvidé la contraseña", "sec270_21": "Olvidé mi PIN", "sec270_22": "Acceso rápido con PIN", "sec270_23": "Código personal", "sec270_24": "Usar contraseña de la bóveda", "sec270_25": "Restablecer código personal", "sec270_26": "Si olvidaste tu PIN, podés elegir uno nuevo con la contraseña de la bóveda. Tus registros se conservarán.", "sec270_27": "Contraseña de la bóveda", "sec270_28": "Cantidad de dígitos del nuevo PIN", "sec270_29": "4 dígitos", "sec270_30": "6 dígitos", "sec270_31": "Nuevo PIN", "sec270_32": "Confirmar nuevo PIN", "sec270_33": "Restablecer PIN", "sec270_34": "Olvidé también la contraseña", "sec270_35": "Cancelar", "sec270_36": "Recuperar acceso", "sec270_37": "Código de recuperación", "sec270_38": "Nueva contraseña", "sec270_39": "Confirmar nueva contraseña", "sec270_40": "Restablecer contraseña", "sec270_41": "Seguridad de acceso", "sec270_42": "El PIN permite volver a una sesión abierta. Al cerrar completamente la bóveda se requiere la contraseña larga. El PIN no es la clave de cifrado.", "sec270_43": "Establecer código personal", "sec270_44": "Cambiar código personal", "sec270_45": "Desactivar PIN", "sec270_46": "PIN vigente", "sec270_47": "Cantidad de dígitos", "sec270_48": "Confirmar PIN", "sec270_49": "Confirmar", "sec270_50": "Seguridad local", "sec270_51": "Bloquear con PIN", "sec270_52": "Cerrar y bloquear", "sec270_53": "Tus registros permanecen en este dispositivo.", "sec270_54": "PIN activado · {n} dígitos", "sec270_55": "PIN desactivado", "sec270_56": "Introducí tu PIN de {n} dígitos.", "sec270_57": "Bóveda cerrada.", "sec270_58": "Introducí dos contraseñas iguales de al menos 12 caracteres.", "sec270_59": "Bóveda cifrada creada y verificada.", "sec270_60": "No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.", "sec270_61": "El código de recuperación no coincide.", "sec270_62": "No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.", "sec270_63": "Introducí tu código de recuperación.", "sec270_64": "Contraseña restablecida. Desbloqueá con la nueva.", "sec270_65": "No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.", "sec270_66": "Introducí dos PIN iguales de la longitud elegida.", "sec270_67": "PIN incorrecto.", "sec270_68": "Configuración guardada.", "sec270_69": "No se pudo guardar la configuración.", "sec270_70": "Sesión bloqueada.", "sec270_71": "Por seguridad, ingresá la contraseña de la bóveda.", "sec270_72": "Introducí la contraseña de la bóveda para elegir un PIN nuevo.", "sec270_73": "Usá el código de recuperación que guardaste.", "sec270_74": "PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.", "sec270_75": "No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.", "sec270_76": "Se inició la descarga de la tarjeta. Guardala en un lugar privado.", "sec270_77": "Lista para crear una bóveda cifrada.", "sec270_78": "No hay acceso al almacenamiento cifrado. Abrí la aplicación en un navegador compatible, sin modo privado.", "sec270_79": "Guardá este código en privado. No lo compartas."}, "en": {"sec270_0": "A personal space for prayer", "sec270_1": "Local privacy.", "sec270_2": "Your records are protected on this device. Keep your password and recovery code safe.", "sec270_3": "Checking storage…", "sec270_4": "Create encrypted vault", "sec270_5": "Choose a password of at least 12 characters.", "sec270_6": "Vault password", "sec270_7": "Confirm password", "sec270_8": "Create vault", "sec270_9": "Recovery code", "sec270_10": "Keep the code outside the app before continuing.", "sec270_11": "My Prayers · Recovery card", "sec270_12": "Keep this code private and separate from the device. It can recover your vault if you forget the password. Do not share it.", "sec270_13": "Print card", "sec270_14": "Save card (unencrypted text)", "sec270_15": "Anyone with access to the saved file can read the code. Do not save it in a shared or synced folder.", "sec270_16": "Enter the recovery code again", "sec270_17": "Confirm and close vault", "sec270_18": "Protected access", "sec270_19": "Unlock", "sec270_20": "Forgot my password", "sec270_21": "Forgot my PIN", "sec270_22": "Quick PIN access", "sec270_23": "Personal PIN", "sec270_24": "Use vault password", "sec270_25": "Reset personal PIN", "sec270_26": "If you forgot your PIN, use the vault password to choose a new one. Your records will be kept.", "sec270_27": "Vault password", "sec270_28": "New PIN length", "sec270_29": "4 digits", "sec270_30": "6 digits", "sec270_31": "New PIN", "sec270_32": "Confirm new PIN", "sec270_33": "Reset PIN", "sec270_34": "I also forgot my password", "sec270_35": "Cancel", "sec270_36": "Recover access", "sec270_37": "Recovery code", "sec270_38": "New password", "sec270_39": "Confirm new password", "sec270_40": "Reset password", "sec270_41": "Access security", "sec270_42": "Use your PIN to unlock an open session. After closing the vault, use the vault password. The PIN is not the encryption key.", "sec270_43": "Set personal PIN", "sec270_44": "Change personal PIN", "sec270_45": "Disable PIN", "sec270_46": "Current PIN", "sec270_47": "Number of digits", "sec270_48": "Confirm PIN", "sec270_49": "Confirm", "sec270_50": "Local security", "sec270_51": "Lock with PIN", "sec270_52": "Close and lock", "sec270_53": "Your records stay on this device.", "sec270_54": "PIN enabled · {n} digits", "sec270_55": "PIN disabled", "sec270_56": "Enter your {n}-digit PIN.", "sec270_57": "Vault closed.", "sec270_58": "Enter two matching passwords of at least 12 characters.", "sec270_59": "Encrypted vault created and verified.", "sec270_60": "Could not create the vault. If it already exists, reload the file to open it.", "sec270_61": "The recovery code does not match.", "sec270_62": "Unable to unlock: incorrect password or vault problem.", "sec270_63": "Enter your recovery code.", "sec270_64": "Password reset. Unlock with the new password.", "sec270_65": "Could not recover the vault. Check the code and storage.", "sec270_66": "Enter two matching PINs of the selected length.", "sec270_67": "Incorrect PIN.", "sec270_68": "Settings saved.", "sec270_69": "Could not save settings.", "sec270_70": "Session locked.", "sec270_71": "For security, enter the vault password.", "sec270_72": "Enter the vault password to choose a new PIN.", "sec270_73": "Use the recovery code you saved.", "sec270_74": "PIN reset. Open the vault with your password; then you can use the new PIN.", "sec270_75": "Could not reset the PIN. Check the vault password.", "sec270_76": "Card download started. Keep it in a private place.", "sec270_77": "Ready to create an encrypted vault.", "sec270_78": "Encrypted storage is unavailable. Open the app in a compatible browser outside private mode.", "sec270_79": "Keep this code private. Do not share it."}, "pt": {"sec270_0": "Um espaço pessoal de oração", "sec270_1": "Privacidade local.", "sec270_2": "Seus registros são protegidos neste dispositivo. Guarde a senha e o código de recuperação.", "sec270_3": "Verificando armazenamento…", "sec270_4": "Criar cofre criptografado", "sec270_5": "Escolha uma senha de pelo menos 12 caracteres.", "sec270_6": "Senha do cofre", "sec270_7": "Confirmar senha", "sec270_8": "Criar cofre", "sec270_9": "Código de recuperação", "sec270_10": "Guarde o código fora do aplicativo antes de continuar.", "sec270_11": "Minhas orações · Cartão de recuperação", "sec270_12": "Guarde o código em um local privado, separado do dispositivo. Ele recupera o cofre se você esquecer a senha. Não o compartilhe.", "sec270_13": "Imprimir cartão", "sec270_14": "Salvar cartão (texto não criptografado)", "sec270_15": "Quem tiver acesso ao arquivo salvo poderá ler o código. Não o guarde em pasta compartilhada ou sincronizada.", "sec270_16": "Digite novamente o código de recuperação", "sec270_17": "Confirmar e fechar cofre", "sec270_18": "Acesso protegido", "sec270_19": "Desbloquear", "sec270_20": "Esqueci a senha", "sec270_21": "Esqueci meu PIN", "sec270_22": "Acesso rápido com PIN", "sec270_23": "Código pessoal", "sec270_24": "Usar senha do cofre", "sec270_25": "Redefinir código pessoal", "sec270_26": "Se esqueceu seu PIN, use a senha do cofre para escolher outro. Seus registros serão mantidos.", "sec270_27": "Senha do cofre", "sec270_28": "Quantidade de dígitos do novo PIN", "sec270_29": "4 dígitos", "sec270_30": "6 dígitos", "sec270_31": "Novo PIN", "sec270_32": "Confirmar novo PIN", "sec270_33": "Redefinir PIN", "sec270_34": "Também esqueci a senha", "sec270_35": "Cancelar", "sec270_36": "Recuperar acesso", "sec270_37": "Código de recuperação", "sec270_38": "Nova senha", "sec270_39": "Confirmar nova senha", "sec270_40": "Redefinir senha", "sec270_41": "Segurança de acesso", "sec270_42": "Use o PIN para desbloquear uma sessão aberta. Após fechar o cofre, use a senha do cofre. O PIN não é a chave de criptografia.", "sec270_43": "Definir código pessoal", "sec270_44": "Alterar código pessoal", "sec270_45": "Desativar PIN", "sec270_46": "PIN atual", "sec270_47": "Quantidade de dígitos", "sec270_48": "Confirmar PIN", "sec270_49": "Confirmar", "sec270_50": "Segurança local", "sec270_51": "Bloquear com PIN", "sec270_52": "Fechar e bloquear", "sec270_53": "Seus registros permanecem neste dispositivo.", "sec270_54": "PIN ativado · {n} dígitos", "sec270_55": "PIN desativado", "sec270_56": "Digite seu PIN de {n} dígitos.", "sec270_57": "Cofre fechado.", "sec270_58": "Digite duas senhas iguais com pelo menos 12 caracteres.", "sec270_59": "Cofre criptografado criado e verificado.", "sec270_60": "Não foi possível criar o cofre. Se já existir, recarregue o arquivo para abri-lo.", "sec270_61": "O código de recuperação não coincide.", "sec270_62": "Não foi possível desbloquear: senha incorreta ou problema no cofre.", "sec270_63": "Digite seu código de recuperação.", "sec270_64": "Senha redefinida. Desbloqueie com a nova senha.", "sec270_65": "Não foi possível recuperar o cofre. Verifique o código e o armazenamento.", "sec270_66": "Digite dois PINs iguais com a quantidade de dígitos escolhida.", "sec270_67": "PIN incorreto.", "sec270_68": "Configuração salva.", "sec270_69": "Não foi possível salvar a configuração.", "sec270_70": "Sessão bloqueada.", "sec270_71": "Por segurança, digite a senha do cofre.", "sec270_72": "Digite a senha do cofre para escolher um novo PIN.", "sec270_73": "Use o código de recuperação que guardou.", "sec270_74": "PIN redefinido. Abra o cofre com sua senha; depois use o novo PIN.", "sec270_75": "Não foi possível redefinir o PIN. Verifique a senha do cofre.", "sec270_76": "Download do cartão iniciado. Guarde-o em local privado.", "sec270_77": "Pronto para criar um cofre criptografado.", "sec270_78": "Armazenamento criptografado indisponível. Abra em um navegador compatível, fora do modo privado.", "sec270_79": "Guarde este código em privado. Não o compartilhe."}, "fr": {"sec270_0": "Un espace personnel de prière", "sec270_1": "Confidentialité locale.", "sec270_2": "Vos données sont protégées sur cet appareil. Conservez votre mot de passe et votre code de récupération.", "sec270_3": "Vérification du stockage…", "sec270_4": "Créer un coffre chiffré", "sec270_5": "Choisissez un mot de passe d’au moins 12 caractères.", "sec270_6": "Mot de passe du coffre", "sec270_7": "Confirmer le mot de passe", "sec270_8": "Créer le coffre", "sec270_9": "Code de récupération", "sec270_10": "Conservez le code hors de l’application avant de continuer.", "sec270_11": "Mes prières · Carte de récupération", "sec270_12": "Conservez ce code en lieu privé, séparé de l’appareil. Il permet de récupérer le coffre si vous oubliez le mot de passe. Ne le partagez pas.", "sec270_13": "Imprimer la carte", "sec270_14": "Enregistrer la carte (texte non chiffré)", "sec270_15": "Toute personne ayant accès au fichier enregistré peut lire le code. Ne le placez pas dans un dossier partagé ou synchronisé.", "sec270_16": "Saisissez à nouveau le code de récupération", "sec270_17": "Confirmer et fermer le coffre", "sec270_18": "Accès protégé", "sec270_19": "Déverrouiller", "sec270_20": "Mot de passe oublié", "sec270_21": "Code PIN oublié", "sec270_22": "Accès rapide par PIN", "sec270_23": "Code personnel", "sec270_24": "Utiliser le mot de passe du coffre", "sec270_25": "Réinitialiser le code personnel", "sec270_26": "Si vous avez oublié votre PIN, utilisez le mot de passe du coffre pour en choisir un nouveau. Vos données seront conservées.", "sec270_27": "Mot de passe du coffre", "sec270_28": "Nombre de chiffres du nouveau PIN", "sec270_29": "4 chiffres", "sec270_30": "6 chiffres", "sec270_31": "Nouveau PIN", "sec270_32": "Confirmer le nouveau PIN", "sec270_33": "Réinitialiser le PIN", "sec270_34": "J’ai aussi oublié le mot de passe", "sec270_35": "Annuler", "sec270_36": "Récupérer l’accès", "sec270_37": "Code de récupération", "sec270_38": "Nouveau mot de passe", "sec270_39": "Confirmer le nouveau mot de passe", "sec270_40": "Réinitialiser le mot de passe", "sec270_41": "Sécurité d’accès", "sec270_42": "Le PIN déverrouille une session ouverte. Après fermeture du coffre, utilisez son mot de passe. Le PIN n’est pas la clé de chiffrement.", "sec270_43": "Définir un code personnel", "sec270_44": "Modifier le code personnel", "sec270_45": "Désactiver le PIN", "sec270_46": "PIN actuel", "sec270_47": "Nombre de chiffres", "sec270_48": "Confirmer le PIN", "sec270_49": "Confirmer", "sec270_50": "Sécurité locale", "sec270_51": "Verrouiller avec le PIN", "sec270_52": "Fermer et verrouiller", "sec270_53": "Vos données restent sur cet appareil.", "sec270_54": "PIN activé · {n} chiffres", "sec270_55": "PIN désactivé", "sec270_56": "Saisissez votre PIN à {n} chiffres.", "sec270_57": "Coffre fermé.", "sec270_58": "Saisissez deux mots de passe identiques d’au moins 12 caractères.", "sec270_59": "Coffre chiffré créé et vérifié.", "sec270_60": "Impossible de créer le coffre. S’il existe déjà, rechargez le fichier pour l’ouvrir.", "sec270_61": "Le code de récupération ne correspond pas.", "sec270_62": "Déverrouillage impossible : mot de passe incorrect ou problème du coffre.", "sec270_63": "Saisissez votre code de récupération.", "sec270_64": "Mot de passe réinitialisé. Déverrouillez avec le nouveau.", "sec270_65": "Impossible de récupérer le coffre. Vérifiez le code et le stockage.", "sec270_66": "Saisissez deux PIN identiques de la longueur choisie.", "sec270_67": "PIN incorrect.", "sec270_68": "Paramètres enregistrés.", "sec270_69": "Impossible d’enregistrer les paramètres.", "sec270_70": "Session verrouillée.", "sec270_71": "Pour votre sécurité, saisissez le mot de passe du coffre.", "sec270_72": "Saisissez le mot de passe du coffre pour choisir un nouveau PIN.", "sec270_73": "Utilisez le code de récupération que vous avez conservé.", "sec270_74": "PIN réinitialisé. Ouvrez le coffre avec votre mot de passe ; vous pourrez ensuite utiliser le nouveau PIN.", "sec270_75": "Impossible de réinitialiser le PIN. Vérifiez le mot de passe du coffre.", "sec270_76": "Téléchargement de la carte lancé. Conservez-la en lieu sûr.", "sec270_77": "Prêt à créer un coffre chiffré.", "sec270_78": "Stockage chiffré indisponible. Ouvrez dans un navigateur compatible, hors navigation privée.", "sec270_79": "Gardez ce code confidentiel. Ne le partagez pas."}, "it": {"sec270_0": "Uno spazio personale di preghiera", "sec270_1": "Privacy locale.", "sec270_2": "I dati sono protetti su questo dispositivo. Conserva password e codice di recupero.", "sec270_3": "Verifica della memoria…", "sec270_4": "Crea cassaforte cifrata", "sec270_5": "Scegli una password di almeno 12 caratteri.", "sec270_6": "Password della cassaforte", "sec270_7": "Conferma password", "sec270_8": "Crea cassaforte", "sec270_9": "Codice di recupero", "sec270_10": "Conserva il codice fuori dall’app prima di continuare.", "sec270_11": "Le mie preghiere · Scheda di recupero", "sec270_12": "Conserva il codice in un luogo privato, separato dal dispositivo. Permette di recuperare la cassaforte se dimentichi la password. Non condividerlo.", "sec270_13": "Stampa scheda", "sec270_14": "Salva scheda (testo non cifrato)", "sec270_15": "Chiunque acceda al file salvato può leggere il codice. Non salvarlo in una cartella condivisa o sincronizzata.", "sec270_16": "Inserisci di nuovo il codice di recupero", "sec270_17": "Conferma e chiudi cassaforte", "sec270_18": "Accesso protetto", "sec270_19": "Sblocca", "sec270_20": "Ho dimenticato la password", "sec270_21": "Ho dimenticato il PIN", "sec270_22": "Accesso rapido con PIN", "sec270_23": "Codice personale", "sec270_24": "Usa password della cassaforte", "sec270_25": "Reimposta codice personale", "sec270_26": "Se hai dimenticato il PIN, usa la password della cassaforte per sceglierne uno nuovo. I tuoi dati saranno conservati.", "sec270_27": "Password della cassaforte", "sec270_28": "Numero di cifre del nuovo PIN", "sec270_29": "4 cifre", "sec270_30": "6 cifre", "sec270_31": "Nuovo PIN", "sec270_32": "Conferma nuovo PIN", "sec270_33": "Reimposta PIN", "sec270_34": "Ho dimenticato anche la password", "sec270_35": "Annulla", "sec270_36": "Recupera accesso", "sec270_37": "Codice di recupero", "sec270_38": "Nuova password", "sec270_39": "Conferma nuova password", "sec270_40": "Reimposta password", "sec270_41": "Sicurezza di accesso", "sec270_42": "Il PIN sblocca una sessione aperta. Dopo aver chiuso la cassaforte, usa la relativa password. Il PIN non è la chiave di cifratura.", "sec270_43": "Imposta codice personale", "sec270_44": "Modifica codice personale", "sec270_45": "Disattiva PIN", "sec270_46": "PIN attuale", "sec270_47": "Numero di cifre", "sec270_48": "Conferma PIN", "sec270_49": "Conferma", "sec270_50": "Sicurezza locale", "sec270_51": "Blocca con PIN", "sec270_52": "Chiudi e blocca", "sec270_53": "I tuoi dati restano su questo dispositivo.", "sec270_54": "PIN attivato · {n} cifre", "sec270_55": "PIN disattivato", "sec270_56": "Inserisci il PIN di {n} cifre.", "sec270_57": "Cassaforte chiusa.", "sec270_58": "Inserisci due password identiche di almeno 12 caratteri.", "sec270_59": "Cassaforte cifrata creata e verificata.", "sec270_60": "Impossibile creare la cassaforte. Se esiste già, ricarica il file per aprirla.", "sec270_61": "Il codice di recupero non coincide.", "sec270_62": "Impossibile sbloccare: password errata o problema della cassaforte.", "sec270_63": "Inserisci il codice di recupero.", "sec270_64": "Password reimpostata. Sblocca con la nuova password.", "sec270_65": "Impossibile recuperare la cassaforte. Controlla il codice e la memoria.", "sec270_66": "Inserisci due PIN identici della lunghezza scelta.", "sec270_67": "PIN errato.", "sec270_68": "Impostazioni salvate.", "sec270_69": "Impossibile salvare le impostazioni.", "sec270_70": "Sessione bloccata.", "sec270_71": "Per sicurezza, inserisci la password della cassaforte.", "sec270_72": "Inserisci la password della cassaforte per scegliere un nuovo PIN.", "sec270_73": "Usa il codice di recupero che hai conservato.", "sec270_74": "PIN reimpostato. Apri la cassaforte con la password; poi potrai usare il nuovo PIN.", "sec270_75": "Impossibile reimpostare il PIN. Verifica la password della cassaforte.", "sec270_76": "Download della scheda avviato. Conservala in un luogo privato.", "sec270_77": "Pronto a creare una cassaforte cifrata.", "sec270_78": "Memoria cifrata non disponibile. Apri in un browser compatibile fuori dalla modalità privata.", "sec270_79": "Mantieni privato questo codice. Non condividerlo."}, "de": {"sec270_0": "Ein persönlicher Raum für Gebet", "sec270_1": "Lokaler Datenschutz.", "sec270_2": "Deine Einträge werden auf diesem Gerät geschützt. Bewahre Passwort und Wiederherstellungscode sicher auf.", "sec270_3": "Speicher wird geprüft…", "sec270_4": "Verschlüsselten Tresor erstellen", "sec270_5": "Wähle ein Passwort mit mindestens 12 Zeichen.", "sec270_6": "Tresorpasswort", "sec270_7": "Passwort bestätigen", "sec270_8": "Tresor erstellen", "sec270_9": "Wiederherstellungscode", "sec270_10": "Bewahre den Code außerhalb der App auf, bevor du fortfährst.", "sec270_11": "Meine Gebete · Wiederherstellungskarte", "sec270_12": "Bewahre diesen Code privat und getrennt vom Gerät auf. Er ermöglicht die Wiederherstellung des Tresors, falls du das Passwort vergisst. Teile ihn nicht.", "sec270_13": "Karte drucken", "sec270_14": "Karte speichern (unverschlüsselter Text)", "sec270_15": "Wer Zugriff auf die gespeicherte Datei hat, kann den Code lesen. Speichere sie nicht in einem freigegebenen oder synchronisierten Ordner.", "sec270_16": "Wiederherstellungscode erneut eingeben", "sec270_17": "Bestätigen und Tresor schließen", "sec270_18": "Geschützter Zugang", "sec270_19": "Entsperren", "sec270_20": "Passwort vergessen", "sec270_21": "PIN vergessen", "sec270_22": "Schnellzugriff mit PIN", "sec270_23": "Persönliche PIN", "sec270_24": "Tresorpasswort verwenden", "sec270_25": "Persönliche PIN zurücksetzen", "sec270_26": "Wenn du deine PIN vergessen hast, kannst du mit dem Tresorpasswort eine neue wählen. Deine Einträge bleiben erhalten.", "sec270_27": "Tresorpasswort", "sec270_28": "Anzahl der Ziffern der neuen PIN", "sec270_29": "4 Ziffern", "sec270_30": "6 Ziffern", "sec270_31": "Neue PIN", "sec270_32": "Neue PIN bestätigen", "sec270_33": "PIN zurücksetzen", "sec270_34": "Auch das Passwort vergessen", "sec270_35": "Abbrechen", "sec270_36": "Zugang wiederherstellen", "sec270_37": "Wiederherstellungscode", "sec270_38": "Neues Passwort", "sec270_39": "Neues Passwort bestätigen", "sec270_40": "Passwort zurücksetzen", "sec270_41": "Zugangsschutz", "sec270_42": "Die PIN entsperrt eine offene Sitzung. Nach dem Schließen des Tresors benötigst du das Tresorpasswort. Die PIN ist nicht der Verschlüsselungsschlüssel.", "sec270_43": "Persönliche PIN festlegen", "sec270_44": "Persönliche PIN ändern", "sec270_45": "PIN deaktivieren", "sec270_46": "Aktuelle PIN", "sec270_47": "Anzahl der Ziffern", "sec270_48": "PIN bestätigen", "sec270_49": "Bestätigen", "sec270_50": "Lokale Sicherheit", "sec270_51": "Mit PIN sperren", "sec270_52": "Schließen und sperren", "sec270_53": "Deine Einträge bleiben auf diesem Gerät.", "sec270_54": "PIN aktiviert · {n} Ziffern", "sec270_55": "PIN deaktiviert", "sec270_56": "Gib deine {n}-stellige PIN ein.", "sec270_57": "Tresor geschlossen.", "sec270_58": "Gib zwei gleiche Passwörter mit mindestens 12 Zeichen ein.", "sec270_59": "Verschlüsselter Tresor erstellt und geprüft.", "sec270_60": "Tresor konnte nicht erstellt werden. Falls er bereits existiert, lade die Datei neu.", "sec270_61": "Der Wiederherstellungscode stimmt nicht überein.", "sec270_62": "Entsperren fehlgeschlagen: falsches Passwort oder Tresorproblem.", "sec270_63": "Gib deinen Wiederherstellungscode ein.", "sec270_64": "Passwort zurückgesetzt. Entsperre mit dem neuen Passwort.", "sec270_65": "Tresor konnte nicht wiederhergestellt werden. Prüfe Code und Speicher.", "sec270_66": "Gib zwei gleiche PINs mit der gewählten Länge ein.", "sec270_67": "Falsche PIN.", "sec270_68": "Einstellungen gespeichert.", "sec270_69": "Einstellungen konnten nicht gespeichert werden.", "sec270_70": "Sitzung gesperrt.", "sec270_71": "Gib aus Sicherheitsgründen das Tresorpasswort ein.", "sec270_72": "Gib das Tresorpasswort ein, um eine neue PIN zu wählen.", "sec270_73": "Verwende den aufbewahrten Wiederherstellungscode.", "sec270_74": "PIN zurückgesetzt. Öffne den Tresor mit deinem Passwort; danach kannst du die neue PIN verwenden.", "sec270_75": "PIN konnte nicht zurückgesetzt werden. Prüfe das Tresorpasswort.", "sec270_76": "Kartendownload gestartet. Bewahre sie privat auf.", "sec270_77": "Bereit zum Erstellen eines verschlüsselten Tresors.", "sec270_78": "Verschlüsselter Speicher nicht verfügbar. Öffne die App in einem kompatiblen Browser außerhalb des Privatmodus.", "sec270_79": "Bewahre diesen Code privat auf. Teile ihn nicht."}};
const sec270Keys={"Prueba integrada · Paso 258": "sec270_0", "Solo datos ficticios.": "sec270_1", "Esta prueba es independiente de la aplicación publicada y de la prueba anterior. No uses tu PIN ni tu contraseña real.": "sec270_2", "Comprobando almacenamiento…": "sec270_3", "Crear bóveda de prueba": "sec270_4", "Se crearán una plegaria y un agradecimiento ficticios. Usá una frase de prueba de al menos 12 caracteres.": "sec270_5", "Contraseña de prueba": "sec270_6", "Confirmar contraseña": "sec270_7", "Crear bóveda": "sec270_8", "Código de recuperación de prueba": "sec270_9", "Copialo y guardalo fuera de esta página para la prueba de recuperación. No es el código del paso anterior.": "sec270_10", "Mis plegarias · Tarjeta de recuperación": "sec270_11", "Guardá este código en un lugar privado, separado del dispositivo. Permite recuperar la bóveda si olvidás la contraseña. No lo compartas. Esta tarjeta es de una prueba ficticia.": "sec270_12", "Imprimir tarjeta": "sec270_13", "Guardar tarjeta (texto sin cifrar)": "sec270_14", "Si guardás el archivo, cualquiera que tenga acceso a él podrá leer el código. No lo guardes en una carpeta compartida ni sincronizada.": "sec270_15", "Volvé a introducir el código de recuperación": "sec270_16", "Confirmar y cerrar bóveda": "sec270_17", "Acceso protegido": "sec270_18", "Desbloquear": "sec270_19", "Olvidé la contraseña": "sec270_20", "Olvidé mi PIN": "sec270_21", "Acceso rápido con PIN": "sec270_22", "Código personal": "sec270_23", "Usar contraseña de la bóveda": "sec270_24", "Restablecer código personal": "sec270_25", "Si olvidaste tu PIN, podés elegir uno nuevo con la contraseña de la bóveda. Tus registros se conservarán.": "sec270_26", "Contraseña de la bóveda": "sec270_27", "Cantidad de dígitos del nuevo PIN": "sec270_28", "4 dígitos": "sec270_29", "6 dígitos": "sec270_30", "Nuevo PIN": "sec270_31", "Confirmar nuevo PIN": "sec270_32", "Restablecer PIN": "sec270_33", "Olvidé también la contraseña": "sec270_34", "Cancelar": "sec270_35", "Recuperar acceso": "sec270_36", "Código de recuperación": "sec270_37", "Nueva contraseña de prueba": "sec270_38", "Confirmar nueva contraseña": "sec270_39", "Restablecer contraseña": "sec270_40", "Seguridad de acceso": "sec270_41", "El PIN permite volver a una sesión abierta. Al cerrar completamente la bóveda se requiere la contraseña larga. El PIN no es la clave de cifrado.": "sec270_42", "Establecer código personal": "sec270_43", "Cambiar código personal": "sec270_44", "Desactivar PIN": "sec270_45", "PIN vigente": "sec270_46", "Cantidad de dígitos": "sec270_47", "Confirmar PIN": "sec270_48", "Confirmar": "sec270_49", "PRUEBA FICTICIA · 258": "sec270_50", "Bloquear con PIN": "sec270_51", "Cerrar y bloquear": "sec270_52", "Solo registros ficticios. Esta prueba no accede a la aplicación publicada.": "sec270_53", "PIN activado · {n} dígitos": "sec270_54", "PIN desactivado": "sec270_55", "Introducí tu PIN de {n} dígitos.": "sec270_56", "Bóveda cerrada.": "sec270_57", "Introducí dos contraseñas iguales de al menos 12 caracteres.": "sec270_58", "Bóveda cifrada creada y verificada.": "sec270_59", "No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.": "sec270_60", "El código de recuperación no coincide.": "sec270_61", "No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.": "sec270_62", "Introducí el código de recuperación de esta prueba.": "sec270_63", "Contraseña restablecida. Desbloqueá con la nueva.": "sec270_64", "No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.": "sec270_65", "Introducí dos PIN iguales de la longitud elegida.": "sec270_66", "PIN incorrecto.": "sec270_67", "Configuración guardada.": "sec270_68", "No se pudo guardar la configuración.": "sec270_69", "Sesión bloqueada.": "sec270_70", "Por seguridad, ingresá la contraseña de la bóveda.": "sec270_71", "Introducí la contraseña de la bóveda para elegir un PIN nuevo.": "sec270_72", "Usá el código de recuperación que guardaste.": "sec270_73", "PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.": "sec270_74", "No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.": "sec270_75", "Se inició la descarga de la tarjeta. Guardala en un lugar privado.": "sec270_76", "Lista para crear una bóveda ficticia.": "sec270_77", "No hay acceso al almacenamiento cifrado en este visor. Abrí el HTML descargado en Chrome.": "sec270_78", "Guardá este código en privado. No lo compartas.": "sec270_79"};
for(const l of Object.keys(sec270Words))Object.assign(dict[l],sec270Words[l]);
function sec270(s,n){const k=sec270Keys[s];return (k?t(k):s).replace('{n}',String(n??''));}
let sec270Status='Comprobando almacenamiento…',sec270Notice='';
const pilotStatus=s=>{sec270Status=s;$('pilotStatus').textContent=sec270(s);};
function sec270SetNotice(s){sec270Notice=s;$('pilotPinNotice').textContent=sec270(s);}

const pilotView=id=>{for(const e of $('pilotGate').querySelectorAll('section'))e.hidden=e.id!==id;};
const pilotClearSecrets=()=>{for(const id of ['pilotPass1','pilotPass2','pilotAckCode','pilotPass','pilotResetCode','pilotResetPass','pilotResetConfirm','forgotPinPassword','forgotPinNew','forgotPinConfirm'])$(id).value='';};
function pilotScrub(){
  entries=[];gratitudes=[];original='';editing=null;selected=null;gratitudeEditingId=null;filter='all';
  for(const id of ['body','gratitudeTitle','gratitudeText','thanksInput'])$(id).value='';
  for(const id of ['items','gratitudeItems','detailText','thanksText','detailDate','detailStatus'])$(id).replaceChildren();
  $('pilotApp').hidden=true;$('pilotApp').inert=true;$('pilotGate').hidden=false;
  pilotRecovery='';pilotPrepared=null;$('pilotRecoveryCode').textContent='';pilotClearSecrets();
  actualizarModoAgradecimiento();show('home');pilotPinCancelForm();
}
function pilotLock(){
 if(pilotBusy)return;
 if(pilotSession){pilotSession.close();pilotSession=null;}
 pilotPin=null;pilotQuick=false;pilotPinFails=0;pilotScrub();pilotView('pilotLocked');pilotStatus('Bóveda cerrada.');
}
function pilotEnter(session){
  pilotSession=session;const r=session.records;entries=r.prayers;gratitudes=r.gratitudes;pilotPin=checkPinConfig(r.pin);pilotQuick=false;pilotPinFails=0;pilotPinRender();
  pilotClearSecrets();pilotLast=Date.now();$('pilotGate').hidden=true;$('pilotApp').hidden=false;$('pilotApp').inert=false;show('home');
}
async function pilotCommit(prayers,thanks){
  if(!pilotSession||pilotQuick||pilotBusy)throw Error('Sesión no disponible');
  pilotBusy=true;$('pilotApp').inert=true;
  try{
    const next={prayers:structuredClone(prayers),gratitudes:structuredClone(thanks),pin:pilotPin};
    await pilotSession.save(next);
    entries=next.prayers;gratitudes=next.gratitudes;
  }finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;}
}
async function pilotRun(fn, error){
  if(pilotBusy)return;pilotBusy=true;const buttons=$('pilotGate').querySelectorAll('button');buttons.forEach(b=>b.disabled=true);
  try{await fn();}catch(e){pilotStatus(error);console.error('Error de acceso:',e.name);}
  finally{pilotBusy=false;buttons.forEach(b=>b.disabled=false);}
}
function pilotPassword(a,b){return a===b&&Array.from(a).length>=12&&a.length<=1024;}
$('pilotCreate').onclick=()=>{
 const p=$('pilotPass1').value,q=$('pilotPass2').value;
 if(!pilotPassword(p,q)){pilotStatus('Introducí dos contraseñas iguales de al menos 12 caracteres.');return;}
 pilotRun(async()=>{pilotClearSecrets();const now=Date.now(), date=new Date(now);const stamp=[date.getFullYear(),String(date.getMonth()+1).padStart(2,'0'),String(date.getDate()).padStart(2,'0')].join('-');
 const initial=releaseReadLegacy();if((initial.prayers.length||initial.gratitudes.length)&&!confirm(t('migrationAsk').replace('{p}',initial.prayers.length).replace('{g}',initial.gratitudes.length))){pilotStatus('');return;} const r=await MPVaultStore.prepare(p,initial);pilotPrepared=r;$('recoveryIdentity').textContent=r.vaultId+' · '+new Date().toLocaleDateString(language());
 pilotRecovery=r.recoveryCode;$('pilotRecoveryCode').textContent=pilotRecovery;pilotView('pilotRecovery');pilotStatus('vaultPrepared304');},'No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.');
};
$('pilotAck').onclick=()=>{const norm=s=>s.toLowerCase().replace(/[\s-]/g,'');const code=$('pilotAckCode').value;if(!pilotPrepared||!pilotRecovery||norm(code)!==norm(pilotRecovery)){pilotStatus('El código de recuperación no coincide.');return;}pilotRun(async()=>{await MPVaultStore.confirmPrepared(pilotPrepared,code);pilotPrepared=null;pilotRecovery='';$('pilotRecoveryCode').textContent='';pilotClearSecrets();pilotView('pilotLocked');pilotStatus('Bóveda cerrada.');$('cancelEnable').hidden=true;$('freeSecurity').hidden=true;document.querySelector('#pilotApp [data-i=sec270_50]').hidden=false;$('pilotPinSettings').hidden=false;$('pilotLock').hidden=false;},'vaultSaveError304');};
$('pilotUnlock').onclick=()=>pilotRun(async()=>{const pass=$('pilotPass').value;pilotClearSecrets();pilotEnter(await MPVaultStore.open(pass));},'No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.');
$('pilotPass').addEventListener('keydown',e=>{if(e.key==='Enter')$('pilotUnlock').click();});
$('pilotRecover').onclick=()=>{pilotClearSecrets();pilotView('pilotReset');pilotStatus('Introducí el código de recuperación de esta prueba.');};
$('pilotResetCancel').onclick=pilotLock;
$('pilotResetDo').onclick=()=>{const code=$('pilotResetCode').value,p=$('pilotResetPass').value,q=$('pilotResetConfirm').value;if(!pilotPassword(p,q)){pilotStatus('Introducí dos contraseñas iguales de al menos 12 caracteres.');return;}pilotRun(async()=>{pilotClearSecrets();await MPVaultStore.reset(code,p);pilotView('pilotLocked');pilotStatus('Contraseña restablecida. Desbloqueá con la nueva.');},'No se pudo recuperar la bóveda. Revisá el código y el almacenamiento.');};
$('pilotLock').onclick=pilotLock;
function pilotIdle(){if(!pilotBusy&&pilotSession&&(!pilotSession.free||pilotPin)&&!pilotQuick&&Date.now()-pilotLast>=300000)pilotPin?pilotQuickLock():pilotLock();}
for(const ev of ['pointerdown','keydown','input','scroll'])document.addEventListener(ev,()=>{pilotIdle();if(pilotSession&&!pilotQuick)pilotLast=Date.now();},{capture:true,passive:true});
setInterval(pilotIdle,1000);document.addEventListener('visibilitychange',pilotIdle);window.addEventListener('focus',pilotIdle);
// PIN local al registro cifrado; la sesión rápida retiene la clave en memoria.
const pinValid=(v,n)=>[4,6].includes(n)&&typeof v==='string'&&v.length===n&&/^[0-9]+$/.test(v);
const pinHex=a=>Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');
function checkPinConfig(p){if(p==null)return null;if(![4,6].includes(p.length)||!/^([0-9a-f]{32})$/.test(p.salt)||!/^([0-9a-f]{64})$/.test(p.hash))throw Error('PIN dañado');return p;}
async function pinHash(v,salt){const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(v),'PBKDF2',false,['deriveBits']);return pinHex(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:Uint8Array.from(salt.match(/../g),x=>parseInt(x,16)),iterations:600000},key,256)));}
async function pinMake(v,n){if(!pinValid(v,n))throw Error('PIN inválido');const salt=pinHex(crypto.getRandomValues(new Uint8Array(16)));return {length:n,salt,hash:await pinHash(v,salt)};}
async function pinMatches(v,p){return !!p&&pinValid(v,p.length)&&await pinHash(v,p.salt)===p.hash;}
function pilotPinCancelForm(){for(const id of ['pilotOldPin','pilotNewPin','pilotConfirmPin','pilotPinInput'])$(id).value='';$('pilotPinForm').hidden=true;pilotPinMode=null;sec270SetNotice('');}
function pilotPinRender(){ $('pilotPinState').textContent=pilotPin?sec270('PIN activado · {n} dígitos',pilotPin.length):sec270('PIN desactivado');$('pilotPinSetup').textContent=sec270(pilotPin?'Cambiar código personal':'Establecer código personal');$('pilotPinDisable').hidden=!pilotPin;$('forgotPinSettings').hidden=!pilotPin;$('pilotQuickLock').hidden=!pilotPin; }
function pilotPinLengths(){const n=Number($('pilotPinLength').value);for(const id of ['pilotNewPin','pilotConfirmPin']){$(id).maxLength=n;$(id).value='';}}
function pilotPinForm(mode){if(!pilotSession||pilotQuick||pilotBusy)return;pilotPinCancelForm();pilotPinMode=mode;$('pilotOldWrap').hidden=!pilotPin;$('pilotNewWrap').hidden=mode==='disable';$('pilotPinForm').hidden=false;$('pilotPinLength').value=String(pilotPin?.length||4);$('pilotOldPin').maxLength=pilotPin?.length||6;pilotPinLengths();}
for(const id of ['pilotOldPin','pilotNewPin','pilotConfirmPin','pilotPinInput'])$(id).addEventListener('input',e=>{e.target.value=e.target.value.replace(/[^0-9]/g,'').slice(0,e.target.maxLength>0?e.target.maxLength:6);});
$('pilotPinLength').onchange=pilotPinLengths;$('pilotPinSetup').onclick=()=>pilotPinForm('set');$('pilotPinDisable').onclick=()=>pilotPinForm('disable');$('pilotPinCancel').onclick=pilotPinCancelForm;
$('pilotPinSave').onclick=async()=>{if(pilotBusy||pilotQuick||!pilotSession||!pilotPinMode)return;const mode=pilotPinMode,old=$('pilotOldPin').value,n=Number($('pilotPinLength').value),v=$('pilotNewPin').value,q=$('pilotConfirmPin').value;
 if(mode==='set'&&(!pinValid(v,n)||v!==q)){sec270SetNotice('Introducí dos PIN iguales de la longitud elegida.');return;}
 pilotBusy=true;$('pilotApp').inert=true;let forceClose=false;
 try{if(pilotPin&&!await pinMatches(old,pilotPin)){pilotPinFails++;forceClose=pilotPinFails>=5;$('pilotOldPin').value='';sec270SetNotice('PIN incorrecto.');return;}
 const next=mode==='disable'?null:await pinMake(v,n);if(next&&pilotSession.free){const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));next.recovery=await pinHash(code,next.salt);if(!await showPinRecoveryCard(code))return;}await pilotSession.save({prayers:entries,gratitudes:gratitudes,pin:next});pilotPin=next;pilotPinFails=0;pilotPinCancelForm();pilotPinRender();sec270SetNotice('Configuración guardada.');
 }catch{sec270SetNotice('No se pudo guardar la configuración.');}finally{pilotBusy=false;$('pilotApp').inert=false;pilotLast=Date.now();if(forceClose)pilotLock();}};
function pilotQuickLock(){if(!pilotSession||!pilotPin||pilotBusy||pilotQuick)return;pilotQuick=true;pilotScrub();$('pilotPinInput').maxLength=pilotPin.length;$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);pilotView('pilotPinGate');pilotStatus('Sesión bloqueada.');$('pilotPinInput').focus();}
$('pilotQuickLock').onclick=pilotQuickLock;$('pilotPinFull').onclick=pilotLock;
$('pilotPinUnlock').onclick=async()=>{if(!pilotQuick||!pilotSession||pilotBusy)return;if(pilotSession?.free&&Date.now()<freeCooldown){pilotStatus(t('freeWait'));return;}const v=$('pilotPinInput').value;$('pilotPinInput').value='';pilotBusy=true;$('pilotPinUnlock').disabled=true;$('pilotPinFull').disabled=true;$('forgotPinQuick').disabled=true;let close=false;
 try{if(await pinMatches(v,pilotPin)){if(pilotSession.free)enterFree(pilotSession);else pilotEnter(pilotSession);pilotStatus('');}else{pilotPinFails++;close=pilotPinFails>=5;pilotStatus('PIN incorrecto.');}}catch{close=true;}finally{pilotBusy=false;$('pilotPinUnlock').disabled=false;$('pilotPinFull').disabled=false;$('forgotPinQuick').disabled=false;if(close){if(pilotSession?.free){freeCooldown=Date.now()+300000;try{localStorage.setItem(preferenceKey('free-pin-until'),String(freeCooldown));}catch{}pilotStatus(t('freeWait'));}else{pilotLock();pilotStatus('Por seguridad, ingresá la contraseña de la bóveda.');}}}};
$('pilotPinInput').addEventListener('keydown',e=>{if(e.key==='Enter')$('pilotPinUnlock').click();});
// Paso 228: restablecimiento del PIN con autenticación fuerte y tarjeta local.
function forgotPinLengths(){const n=Number($('forgotPinLength').value);for(const id of ['forgotPinNew','forgotPinConfirm']){$(id).value='';$(id).maxLength=n;}}
$('forgotPinLength').onchange=forgotPinLengths;
for(const id of ['forgotPinNew','forgotPinConfirm'])$(id).addEventListener('input',e=>{e.target.value=e.target.value.replace(/[^0-9]/g,'').slice(0,e.target.maxLength);});
function openForgotPin(){if(pilotBusy)return;pilotLock();$('forgotPinLength').value='4';forgotPinLengths();pilotView('forgotPinPanel');pilotStatus('Introducí la contraseña de la bóveda para elegir un PIN nuevo.');$('forgotPinPassword').focus();}
for(const id of ['forgotPinLocked','forgotPinQuick','forgotPinSettings'])$(id).onclick=openForgotPin;
$('forgotPinCancel').onclick=pilotLock;
$('forgotPinPass').onclick=()=>{pilotClearSecrets();pilotView('pilotReset');pilotStatus('Usá el código de recuperación que guardaste.');};
$('forgotPinDo').onclick=()=>{
 if(pilotBusy||pilotSession)return;
 const p=$('forgotPinPassword').value,n=Number($('forgotPinLength').value),v=$('forgotPinNew').value,q=$('forgotPinConfirm').value;
 if(!pinValid(v,n)||v!==q){pilotStatus('Introducí dos PIN iguales de la longitud elegida.');return;}
 pilotRun(async()=>{pilotClearSecrets();const session=await MPVaultStore.open(p);try{const records=session.records;records.pin=await pinMake(v,n);await session.save(records);}finally{session.close();}pilotView('pilotLocked');pilotStatus('PIN restablecido. Abrí la bóveda con tu contraseña; después podrás usar el nuevo PIN.');},'No se pudo restablecer el PIN. Verificá la contraseña de la bóveda.');
};
$('printRecovery').onclick=()=>{if(!pilotRecovery||pilotBusy)return;document.body.classList.add('print-recovery');try{window.print();}finally{document.body.classList.remove('print-recovery');}};
$('downloadRecovery').onclick=()=>{if(!pilotRecovery||pilotBusy)return;const text=sec270('Mis plegarias · Tarjeta de recuperación')+' · '+$('recoveryIdentity').textContent+'\n\n'+pilotRecovery+'\n\n'+sec270('Guardá este código en privado. No lo compartas.')+'\n';const url=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}));const a=document.createElement('a');a.href=url;a.download='mis-plegarias-tarjeta-'+(pilotPrepared?.vaultId||'local')+'-'+new Date().toLocaleDateString('sv-SE')+'-'+new Date().toTimeString().slice(0,8).replace(/:/g,'-')+'.txt';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);pilotStatus('Se inició la descarga de la tarjeta. Guardala en un lugar privado.');};
(async()=>{try{if(!crypto.subtle||!indexedDB)throw Error('Unavailable');const mode=await MPVaultStore.mode();if(mode==='protected')pilotLock();else if(mode==='free'){const session=await MPVaultStore.openFree();if(session.records.pin)freeLock(session);else enterFree(session);}else{pilotView('welcome');pilotStatus('');}}catch{pilotView('');pilotStatus('No hay acceso al almacenamiento cifrado en este visor. Abrí el HTML descargado en Chrome.');}})();


;

// Feedback: explicitly opt-in, no access to prayer data, no automatic network requests.
const feedbackTranslations = {"es": {"fbTitle": "Opiniones y sugerencias", "fbIntro": "Tu opinión nos importa.", "fbRate": "¿Cómo evaluás nuestra aplicación?", "fbImprove": "¿Cómo podemos mejorar?", "fbPlaceholder": "Escribí tu sugerencia aquí...", "fbPrivacy": "Solo se incluirán la evaluación y la sugerencia. No se adjuntarán tus plegarias ni tus agradecimientos. El correo mostrará tu dirección al destinatario.", "fbPreview": "Revisar evaluación", "fbTo": "Destinatario:", "fbOpenMail": "Abrir correo", "fbMailHelp": "Se abrirá tu aplicación de correo. Revisá y enviá el mensaje desde allí. Si no se abre, copiá el texto.", "fbCopy": "Copiar mensaje", "fbCopied": "Mensaje copiado.", "fbCopyFail": "No se pudo copiar. Seleccioná y copiá el texto de la vista previa.", "fbSubject": "Evaluación de Mis plegarias", "fbRatingLabel": "Evaluación", "fbSuggestionLabel": "Sugerencia", "fbNoRating": "Sin calificación", "fbStarOne": "estrella", "fbStarMany": "estrellas", "fbSelect": "Elegí las estrellas (opcional)", "fbCount": "caracteres"}, "en": {"fbTitle": "Feedback and suggestions", "fbIntro": "Your opinion matters to us.", "fbRate": "How would you rate our app?", "fbImprove": "How can we improve?", "fbPlaceholder": "Write your suggestion here...", "fbPrivacy": "Only your rating and suggestion will be included. Your prayers and thanksgivings will not be attached. The recipient will see your email address.", "fbPreview": "Review feedback", "fbTo": "Recipient:", "fbOpenMail": "Open email", "fbMailHelp": "Your email app will open. Review and send the message there. If it does not open, copy the text.", "fbCopy": "Copy message", "fbCopied": "Message copied.", "fbCopyFail": "Could not copy. Select and copy the preview text.", "fbSubject": "My Prayers feedback", "fbRatingLabel": "Rating", "fbSuggestionLabel": "Suggestion", "fbNoRating": "Not rated", "fbStarOne": "star", "fbStarMany": "stars", "fbSelect": "Select stars (optional)", "fbCount": "characters"}, "pt": {"fbTitle": "Opiniões e sugestões", "fbIntro": "Sua opinião é importante para nós.", "fbRate": "Como você avalia nosso aplicativo?", "fbImprove": "Como podemos melhorar?", "fbPlaceholder": "Escreva sua sugestão aqui...", "fbPrivacy": "Somente a avaliação e a sugestão serão incluídas. Suas orações e agradecimentos não serão anexados. O destinatário verá seu endereço de e-mail.", "fbPreview": "Revisar avaliação", "fbTo": "Destinatário:", "fbOpenMail": "Abrir e-mail", "fbMailHelp": "Seu aplicativo de e-mail será aberto. Revise e envie a mensagem por lá. Se não abrir, copie o texto.", "fbCopy": "Copiar mensagem", "fbCopied": "Mensagem copiada.", "fbCopyFail": "Não foi possível copiar. Selecione e copie o texto da prévia.", "fbSubject": "Avaliação de Minhas Orações", "fbRatingLabel": "Avaliação", "fbSuggestionLabel": "Sugestão", "fbNoRating": "Sem avaliação", "fbStarOne": "estrela", "fbStarMany": "estrelas", "fbSelect": "Selecione as estrelas (opcional)", "fbCount": "caracteres"}, "fr": {"fbTitle": "Avis et suggestions", "fbIntro": "Votre avis compte pour nous.", "fbRate": "Comment évaluez-vous notre application ?", "fbImprove": "Comment pouvons-nous nous améliorer ?", "fbPlaceholder": "Écrivez votre suggestion ici...", "fbPrivacy": "Seuls votre note et votre suggestion seront incluses. Vos prières et remerciements ne seront pas joints. Le destinataire verra votre adresse e-mail.", "fbPreview": "Vérifier votre avis", "fbTo": "Destinataire :", "fbOpenMail": "Ouvrir la messagerie", "fbMailHelp": "Votre messagerie s’ouvrira. Vérifiez et envoyez le message depuis celle-ci. Si elle ne s’ouvre pas, copiez le texte.", "fbCopy": "Copier le message", "fbCopied": "Message copié.", "fbCopyFail": "Impossible de copier. Sélectionnez et copiez le texte de l’aperçu.", "fbSubject": "Avis sur Mes Prières", "fbRatingLabel": "Note", "fbSuggestionLabel": "Suggestion", "fbNoRating": "Sans note", "fbStarOne": "étoile", "fbStarMany": "étoiles", "fbSelect": "Sélectionnez des étoiles (facultatif)", "fbCount": "caractères"}, "it": {"fbTitle": "Opinioni e suggerimenti", "fbIntro": "La tua opinione è importante per noi.", "fbRate": "Come valuti la nostra applicazione?", "fbImprove": "Come possiamo migliorare?", "fbPlaceholder": "Scrivi qui il tuo suggerimento...", "fbPrivacy": "Saranno inclusi solo la valutazione e il suggerimento. Le tue preghiere e i ringraziamenti non saranno allegati. Il destinatario vedrà il tuo indirizzo e-mail.", "fbPreview": "Rivedi la valutazione", "fbTo": "Destinatario:", "fbOpenMail": "Apri e-mail", "fbMailHelp": "Si aprirà la tua app di posta. Controlla e invia il messaggio da lì. Se non si apre, copia il testo.", "fbCopy": "Copia messaggio", "fbCopied": "Messaggio copiato.", "fbCopyFail": "Impossibile copiare. Seleziona e copia il testo dell’anteprima.", "fbSubject": "Valutazione di Le mie preghiere", "fbRatingLabel": "Valutazione", "fbSuggestionLabel": "Suggerimento", "fbNoRating": "Nessuna valutazione", "fbStarOne": "stella", "fbStarMany": "stelle", "fbSelect": "Seleziona le stelle (facoltativo)", "fbCount": "caratteri"}, "de": {"fbTitle": "Meinungen und Vorschläge", "fbIntro": "Deine Meinung ist uns wichtig.", "fbRate": "Wie bewertest du unsere App?", "fbImprove": "Wie können wir uns verbessern?", "fbPlaceholder": "Schreibe hier deinen Vorschlag...", "fbPrivacy": "Nur deine Bewertung und dein Vorschlag werden aufgenommen. Deine Gebete und Danksagungen werden nicht angehängt. Der Empfänger sieht deine E-Mail-Adresse.", "fbPreview": "Bewertung prüfen", "fbTo": "Empfänger:", "fbOpenMail": "E-Mail öffnen", "fbMailHelp": "Deine E-Mail-App wird geöffnet. Prüfe und sende die Nachricht dort. Falls sie nicht geöffnet wird, kopiere den Text.", "fbCopy": "Nachricht kopieren", "fbCopied": "Nachricht kopiert.", "fbCopyFail": "Kopieren nicht möglich. Markiere und kopiere den Vorschautext.", "fbSubject": "Bewertung von Meine Gebete", "fbRatingLabel": "Bewertung", "fbSuggestionLabel": "Vorschlag", "fbNoRating": "Keine Bewertung", "fbStarOne": "Stern", "fbStarMany": "Sterne", "fbSelect": "Sterne auswählen (optional)", "fbCount": "Zeichen"}};
for (const code of Object.keys(feedbackTranslations)) Object.assign(dict[code], feedbackTranslations[code]);
const feedbackMailOptions={"es": {"fbOpenGmail": "Abrir Gmail", "fbOpenMail": "Otra aplicación de correo", "fbMailHelp": "Elegí Gmail en el navegador u otra aplicación de correo. Revisá el mensaje y envialo desde allí. Gmail requiere Internet y una cuenta de Google; si preferís, copiá el mensaje."}, "en": {"fbOpenGmail": "Open Gmail", "fbOpenMail": "Other email app", "fbMailHelp": "Choose Gmail in your browser or another email app. Review and send the message there. Gmail requires internet access and a Google account; you can also copy the message."}, "pt": {"fbOpenGmail": "Abrir Gmail", "fbOpenMail": "Outro aplicativo de e-mail", "fbMailHelp": "Escolha o Gmail no navegador ou outro aplicativo de e-mail. Revise e envie a mensagem por lá. O Gmail requer internet e uma conta Google; se preferir, copie a mensagem."}, "fr": {"fbOpenGmail": "Ouvrir Gmail", "fbOpenMail": "Autre application de messagerie", "fbMailHelp": "Choisissez Gmail dans le navigateur ou une autre messagerie. Vérifiez et envoyez le message depuis celle-ci. Gmail nécessite Internet et un compte Google ; vous pouvez aussi copier le message."}, "it": {"fbOpenGmail": "Apri Gmail", "fbOpenMail": "Altra app di posta", "fbMailHelp": "Scegli Gmail nel browser o un’altra app di posta. Controlla e invia il messaggio da lì. Gmail richiede Internet e un account Google; puoi anche copiare il messaggio."}, "de": {"fbOpenGmail": "Gmail öffnen", "fbOpenMail": "Andere E-Mail-App", "fbMailHelp": "Wähle Gmail im Browser oder eine andere E-Mail-App. Prüfe und sende die Nachricht dort. Gmail benötigt Internet und ein Google-Konto; du kannst die Nachricht auch kopieren."}};
for(const code of Object.keys(feedbackMailOptions)) Object.assign(dict[code],feedbackMailOptions[code]);
let feedbackStars=0;
const feedbackRecipient='misplegarias.app@gmail.com';
const feedbackStarButtons=Array.from(document.querySelectorAll('[data-feedback-star]'));
const feedbackLimit=v=>Array.from(v).slice(0,100).join('');
function feedbackBody(){
 const msg=feedbackLimit($('feedbackText').value).trim();
 const parts=[];
 if(feedbackStars)parts.push(t('fbRatingLabel')+': '+feedbackStars+'/5 '+ '★'.repeat(feedbackStars));
 if(msg)parts.push(t('fbSuggestionLabel')+': '+msg);
 return parts.join('\n\n');
}
function feedbackUpdate(hidePreview=false){
 const input=$('feedbackText');const limited=feedbackLimit(input.value);if(input.value!==limited)input.value=limited;
 $('feedbackCount').textContent=Array.from(limited).length+' / 100 '+t('fbCount');
 $('feedbackStars').setAttribute('aria-label',t('fbRate'));
 feedbackStarButtons.forEach(b=>{const n=Number(b.dataset.feedbackStar);b.textContent=n<=feedbackStars?'★':'☆';b.setAttribute('aria-pressed',String(n===feedbackStars));b.setAttribute('aria-label',n+' '+t(n===1?'fbStarOne':'fbStarMany'));});
 $('feedbackRating').textContent=feedbackStars?feedbackStars+' / 5 '+t(feedbackStars===1?'fbStarOne':'fbStarMany'):t('fbSelect');
 $('feedbackPreviewBtn').disabled=!feedbackBody();
 if(hidePreview){$('feedbackGmail').removeAttribute('href');$('feedbackPreview').hidden=true;$('feedbackPreviewText').textContent='';$('feedbackNotice').textContent='';}
 else if(!$('feedbackPreview').hidden)$('feedbackPreviewText').textContent=feedbackBody();
}
function feedbackReset(){feedbackStars=0;$('feedbackText').value='';feedbackUpdate(true);}
feedbackStarButtons.forEach(b=>b.addEventListener('click',()=>{const n=Number(b.dataset.feedbackStar);feedbackStars=feedbackStars===n?0:n;feedbackUpdate(true);}));
$('feedbackText').addEventListener('input',()=>feedbackUpdate(true));
$('feedbackPreviewBtn').onclick=()=>{if(!feedbackBody()||!pilotSession||pilotQuick)return;$('feedbackPreviewText').textContent=feedbackBody();$('feedbackGmail').href=feedbackGmailUrl();$('feedbackPreview').hidden=false;$('feedbackNotice').textContent='';};
function feedbackMailto(){return 'mailto:'+feedbackRecipient+'?subject='+encodeURIComponent(t('fbSubject'))+'&body='+encodeURIComponent(feedbackBody());}
function feedbackGmailUrl(){const url=new URL('https://mail.google.com/mail/u/0/');url.search=new URLSearchParams({view:'cm',fs:'1',to:feedbackRecipient,su:t('fbSubject'),body:feedbackBody()}).toString();return url.href;}
$('feedbackGmail').addEventListener('click',event=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody()){event.preventDefault();return;}$('feedbackGmail').href=feedbackGmailUrl();});
$('feedbackMail').onclick=()=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody())return;window.location.href=feedbackMailto();};
$('feedbackCopy').onclick=async()=>{if(!pilotSession||pilotQuick||$('feedbackPreview').hidden||!feedbackBody())return;try{await navigator.clipboard.writeText(feedbackBody());if(pilotSession&&!pilotQuick&&!$('feedbackPreview').hidden)$('feedbackNotice').textContent=t('fbCopied');}catch{if(pilotSession&&!pilotQuick)$('feedbackNotice').textContent=t('fbCopyFail');}};
$('feedbackCancel').onclick=feedbackReset;
const feedbackOriginalScrub=pilotScrub;pilotScrub=function(){feedbackReset();feedbackOriginalScrub();};
const feedbackOriginalTranslate=translate;translate=function(){feedbackOriginalTranslate();feedbackUpdate(true);};
translate();

// Voluntary recommendation; only the fixed public URL is shared.
const recommendationTranslations = {"es": {"recTitle": "Compartí una bendición", "recInvite": "Si te gustó esta aplicación y te fue útil, compartila con tus familiares y amigos.", "recFree": "Mis plegarias es gratuita.", "recShare": "Compartir Mis plegarias", "recCopy": "Copiar enlace", "recCopied": "Enlace copiado.", "recManual": "Seleccioná y copiá el enlace.", "recNoads": "Sin anuncios · Sin suscripciones · Sin cuentas obligatorias.", "recPrivacy": "Solo se comparte el enlace público de la aplicación.", "recLink": "Enlace público"}, "en": {"recTitle": "Share a blessing", "recInvite": "If you liked this app and found it useful, share it with your family and friends.", "recFree": "My Prayers is free.", "recShare": "Share My Prayers", "recCopy": "Copy link", "recCopied": "Link copied.", "recManual": "Select and copy the link.", "recNoads": "No ads · No subscriptions · No account required.", "recPrivacy": "Only the public app link is shared.", "recLink": "Public link"}, "pt": {"recTitle": "Compartilhe uma bênção", "recInvite": "Se você gostou deste aplicativo e ele foi útil, compartilhe-o com seus familiares e amigos.", "recFree": "Minhas Orações é gratuito.", "recShare": "Compartilhar Minhas Orações", "recCopy": "Copiar link", "recCopied": "Link copiado.", "recManual": "Selecione e copie o link.", "recNoads": "Sem anúncios · Sem assinaturas · Sem conta obrigatória.", "recPrivacy": "Somente o link público do aplicativo é compartilhado.", "recLink": "Link público"}, "fr": {"recTitle": "Partagez une bénédiction", "recInvite": "Si cette application vous a plu et vous a été utile, partagez-la avec votre famille et vos amis.", "recFree": "Mes Prières est gratuite.", "recShare": "Partager Mes Prières", "recCopy": "Copier le lien", "recCopied": "Lien copié.", "recManual": "Sélectionnez et copiez le lien.", "recNoads": "Sans publicité · Sans abonnement · Sans compte obligatoire.", "recPrivacy": "Seul le lien public de l’application est partagé.", "recLink": "Lien public"}, "it": {"recTitle": "Condividi una benedizione", "recInvite": "Se questa app ti è piaciuta e ti è stata utile, condividila con familiari e amici.", "recFree": "Le mie preghiere è gratuita.", "recShare": "Condividi Le mie preghiere", "recCopy": "Copia link", "recCopied": "Link copiato.", "recManual": "Seleziona e copia il link.", "recNoads": "Senza pubblicità · Senza abbonamenti · Nessun account obbligatorio.", "recPrivacy": "Viene condiviso solo il link pubblico dell’app.", "recLink": "Link pubblico"}, "de": {"recTitle": "Teile einen Segen", "recInvite": "Wenn dir diese App gefällt und sie dir geholfen hat, teile sie mit deiner Familie und deinen Freunden.", "recFree": "Meine Gebete ist kostenlos.", "recShare": "Meine Gebete teilen", "recCopy": "Link kopieren", "recCopied": "Link kopiert.", "recManual": "Markiere und kopiere den Link.", "recNoads": "Keine Werbung · Keine Abonnements · Kein Konto erforderlich.", "recPrivacy": "Nur der öffentliche App-Link wird geteilt.", "recLink": "Öffentlicher Link"}};
for(const code of Object.keys(recommendationTranslations)) Object.assign(dict[code], recommendationTranslations[code]);
const recommendationUrl='https://1957roberto.github.io/mis-plegarias-beta/';
const recommendationWhatsAppLabels={"es": "Compartir por WhatsApp", "en": "Share via WhatsApp", "pt": "Compartilhar pelo WhatsApp", "fr": "Partager sur WhatsApp", "it": "Condividi su WhatsApp", "de": "Über WhatsApp teilen"};
for(const code of Object.keys(recommendationWhatsAppLabels)) dict[code].recWhatsApp=recommendationWhatsAppLabels[code];
function recommendationWhatsAppUrl(){return 'https://wa.me/?text='+encodeURIComponent(recommendationUrl);}
$('recommendWhatsApp').href=recommendationWhatsAppUrl();
$('recommendWhatsApp').addEventListener('click',event=>{if(!recommendationAllowed())event.preventDefault();});
function recommendationAllowed(){return !!pilotSession && !pilotQuick;}
function recommendationReset(){ $('recommendStatus').textContent=''; $('recommendLink').hidden=true; $('recommendLink').setAttribute('aria-label',t('recLink')); }
async function recommendationCopy(){
  if(!recommendationAllowed())return;
  try{await navigator.clipboard.writeText(recommendationUrl);if(recommendationAllowed())$('recommendStatus').textContent=t('recCopied');}
  catch{if(!recommendationAllowed())return;$('recommendLink').hidden=false;$('recommendLink').focus();$('recommendLink').select();$('recommendStatus').textContent=t('recManual');}
}
$('recommendCopy').onclick=recommendationCopy;
$('recommendShare').onclick=async()=>{
  if(!recommendationAllowed())return;
  if(typeof navigator.share==='function'){
    try{await navigator.share({url:recommendationUrl});return;}
    catch(error){if(error?.name==='AbortError')return;}
  }
  await recommendationCopy();
};
const recommendationOriginalScrub=pilotScrub;pilotScrub=function(){recommendationReset();recommendationOriginalScrub();};
const recommendationOriginalTranslate=translate;translate=function(){recommendationOriginalTranslate();recommendationReset();};
translate();

;


// Encrypted portable backup, distinct from vault and PIN credentials.
const MPBackup=(()=>{
 const F='mis-plegarias-portable-backup', LIMIT=32*1024*1024;
 function valid(r){
  const time=n=>Number.isFinite(n)&&n>0&&n<=8640000000000000;
  const id=x=>typeof x==='string'&&x.length>0&&x.length<=256;
  const str=x=>typeof x==='string';
  const date=x=>{if(!str(x)||!/^\d{4}-\d{2}-\d{2}$/.test(x))return false;const d=new Date(x+'T00:00:00Z');return Number.isFinite(+d)&&d.toISOString().slice(0,10)===x;};
  if(!r||!Array.isArray(r.prayers)||!Array.isArray(r.gratitudes))throw Error('Invalid records');
  if(!r.prayers.every(x=>x&&id(x.id)&&str(x.text)&&time(x.created)&&typeof x.answered==='boolean'&&(x.thanks===undefined||str(x.thanks)))||!r.gratitudes.every(x=>x&&id(x.id)&&str(x.title)&&str(x.text)&&date(x.date)&&(x.created===undefined||time(x.created))))throw Error('Invalid records');
  for(const a of [r.prayers,r.gratitudes])if(new Set(a.map(x=>x.id)).size!==a.length)throw Error('Duplicate IDs');
  return {prayers:r.prayers.map(x=>({id:x.id,text:x.text,created:x.created,answered:x.answered,thanks:x.thanks??''})),gratitudes:r.gratitudes.map(x=>({id:x.id,title:x.title,text:x.text,date:x.date,...(x.created===undefined?{}:{created:x.created})}))};
 }
 async function create(r,p){const clean=valid(r);const {envelope}=await MPVault.create(clean,p);const result={format:F,version:1,envelope};if(JSON.stringify(await read(result,p))!==JSON.stringify(clean))throw Error('Verification');if(JSON.stringify(result).length>LIMIT)throw Error('File too large');return result;}
 async function read(b,p){if(!b||b.format!==F||b.version!==1||!b.envelope||typeof b.envelope.records?.data!=='string'||b.envelope.records.data.length>LIMIT)throw Error('Invalid backup');const h=await MPVault.unlock(b.envelope,p);try{return valid(h.records);}finally{h.close();}}
 function merge(current,incoming){const a=valid(current),b=valid(incoming);const combine=(x,y)=>{const m=new Map(x.map(v=>[v.id,v]));for(const v of y)if(!m.has(v.id))m.set(v.id,v);return [...m.values()];};return {prayers:combine(a.prayers,b.prayers),gratitudes:combine(a.gratitudes,b.gratitudes)};}
 return Object.freeze({create,read,merge,LIMIT});
})();
const bkKeys=['bkTitle','bkIntro','bkExport','bkImport','bkPassword','bkConfirm','bkCreateHelp','bkRestoreHelp','bkInvalid','bkMismatch','bkDownloaded','bkRestored','bkError','bkAsk','bkTooLarge','bkNoChange'];
const bkWords={
es:['Respaldo local cifrado','Guardá una copia cifrada de tus plegarias y agradecimientos. Conservá el archivo y su contraseña por separado.','Crear copia de seguridad','Restaurar copia de seguridad','Contraseña del respaldo','Confirmar contraseña','Elegí una contraseña independiente de al menos 12 caracteres. Sin ella no podrás recuperar esta copia.','Introducí la contraseña con la que creaste este respaldo.','Usá una contraseña de al menos 12 caracteres.','Las contraseñas no coinciden.','Se inició la descarga. Conservá el archivo en un lugar privado.','Registros recuperados correctamente.','No se pudo completar la operación. Revisá el archivo, la contraseña y el almacenamiento.','¿Agregar los registros faltantes? Los actuales se conservarán.','El archivo es demasiado grande.','No hay registros nuevos para incorporar.'],
en:['Encrypted local backup','Keep an encrypted copy of your prayers and thanksgivings. Store the file and password separately.','Create backup','Restore backup','Backup password','Confirm password','Choose a separate password of at least 12 characters. You will need it to recover this backup.','Enter the password used to create this backup.','Use a password of at least 12 characters.','The passwords do not match.','Download started. Keep the file private.','Records restored successfully.','Unable to complete the operation. Check the file, password and storage.','Add missing records? Existing records will be kept.','The file is too large.','No new records to import.'],
pt:['Backup local criptografado','Guarde uma cópia criptografada das suas orações e agradecimentos. Guarde o arquivo e a senha separadamente.','Criar backup','Restaurar backup','Senha do backup','Confirmar senha','Escolha uma senha independente com pelo menos 12 caracteres. Ela será necessária para recuperar o backup.','Digite a senha usada para criar este backup.','Use uma senha com pelo menos 12 caracteres.','As senhas não coincidem.','Download iniciado. Guarde o arquivo em local privado.','Registros recuperados com sucesso.','Não foi possível concluir. Verifique o arquivo, a senha e o armazenamento.','Adicionar registros ausentes? Os atuais serão mantidos.','O arquivo é muito grande.','Não há novos registros para importar.'],
fr:['Sauvegarde locale chiffrée','Conservez une copie chiffrée de vos prières et remerciements. Gardez le fichier et le mot de passe séparément.','Créer une sauvegarde','Restaurer une sauvegarde','Mot de passe de sauvegarde','Confirmer le mot de passe','Choisissez un mot de passe distinct d’au moins 12 caractères. Il sera nécessaire pour restaurer cette copie.','Saisissez le mot de passe utilisé pour créer cette sauvegarde.','Utilisez un mot de passe d’au moins 12 caractères.','Les mots de passe ne correspondent pas.','Téléchargement lancé. Gardez le fichier en lieu sûr.','Données restaurées avec succès.','Opération impossible. Vérifiez le fichier, le mot de passe et le stockage.','Ajouter les données manquantes ? Les données actuelles seront conservées.','Le fichier est trop volumineux.','Aucune nouvelle donnée à importer.'],
it:['Backup locale cifrato','Conserva una copia cifrata delle preghiere e dei ringraziamenti. Conserva il file e la password separatamente.','Crea backup','Ripristina backup','Password del backup','Conferma password','Scegli una password separata di almeno 12 caratteri. Servirà per recuperare il backup.','Inserisci la password usata per creare questo backup.','Usa una password di almeno 12 caratteri.','Le password non coincidono.','Download avviato. Conserva il file in un luogo privato.','Dati ripristinati correttamente.','Operazione non riuscita. Controlla file, password e memoria.','Aggiungere i dati mancanti? I dati attuali saranno conservati.','Il file è troppo grande.','Nessun nuovo dato da importare.'],
de:['Verschlüsselte lokale Sicherung','Bewahre eine verschlüsselte Kopie deiner Gebete und Danksagungen auf. Bewahre Datei und Passwort getrennt auf.','Sicherung erstellen','Sicherung wiederherstellen','Sicherungspasswort','Passwort bestätigen','Wähle ein separates Passwort mit mindestens 12 Zeichen. Es wird zur Wiederherstellung benötigt.','Gib das Passwort ein, mit dem die Sicherung erstellt wurde.','Verwende ein Passwort mit mindestens 12 Zeichen.','Die Passwörter stimmen nicht überein.','Download gestartet. Bewahre die Datei privat auf.','Einträge erfolgreich wiederhergestellt.','Vorgang fehlgeschlagen. Prüfe Datei, Passwort und Speicher.','Fehlende Einträge hinzufügen? Vorhandene Einträge bleiben erhalten.','Die Datei ist zu groß.','Keine neuen Einträge zum Importieren.']};
for(const code of Object.keys(bkWords))bkKeys.forEach((k,i)=>dict[code][k]=bkWords[code][i]);
const bkV10={"es": ["Protegé tus plegarias", "Conservá tus peticiones y agradecimientos, incluso si perdés o cambiás tu teléfono.", "Guardar mis plegarias", "Recuperar mis plegarias", "Guardá una copia de todas tus plegarias en un archivo protegido.", "Recuperá tus plegarias sin eliminar las que ya tenés.", "Introducí tu contraseña de la copia (al menos 12 caracteres).", "Guardar mi copia", "Buscar mi copia guardada", "Archivo elegido: ", "Cambiar contraseña para nuevas copias", "Las copias anteriores conservan su contraseña original.", "Se incorporaron {p} plegarias y {g} agradecimientos. Se conservaron los registros anteriores.", "La descarga se inició. Guardá el archivo fuera del teléfono si querés protegerte de su pérdida."], "en": ["Protect your prayers", "Keep your prayers and thanks even if you lose or replace your phone.", "Save my prayers", "Recover my prayers", "Save a protected copy of all your prayers.", "Recover your prayers without deleting existing ones.", "Enter your copy password (at least 12 characters).", "Save my copy", "Find my saved copy", "Selected file: ", "Change password for new copies", "Older copies retain their original password.", "Added {p} prayers and {g} thanksgivings. Existing records were kept.", "Download started. Keep the file outside your phone to protect against loss."], "pt": ["Proteja suas orações", "Conserve suas orações e agradecimentos mesmo se perder ou trocar o celular.", "Guardar minhas orações", "Recuperar minhas orações", "Guarde uma cópia protegida de todas as orações.", "Recupere suas orações sem apagar as atuais.", "Digite a senha da cópia (mínimo de 12 caracteres).", "Guardar minha cópia", "Buscar minha cópia guardada", "Arquivo escolhido: ", "Alterar senha para novas cópias", "As cópias anteriores mantêm a senha original.", "Foram adicionadas {p} orações e {g} agradecimentos. Os registros anteriores foram mantidos.", "Download iniciado. Guarde o arquivo fora do celular para evitar perdas."], "fr": ["Protégez vos prières", "Conservez vos prières et remerciements même si vous perdez ou changez de téléphone.", "Enregistrer mes prières", "Récupérer mes prières", "Enregistrez une copie protégée de vos prières.", "Récupérez vos prières sans supprimer les anciennes.", "Saisissez le mot de passe de la copie (12 caractères minimum).", "Enregistrer ma copie", "Rechercher ma copie", "Fichier choisi : ", "Changer le mot de passe des nouvelles copies", "Les anciennes copies gardent leur mot de passe initial.", "{p} prières et {g} remerciements ajoutés. Les données précédentes sont conservées.", "Téléchargement lancé. Gardez le fichier hors du téléphone pour éviter sa perte."], "it": ["Proteggi le tue preghiere", "Conserva preghiere e ringraziamenti anche se perdi o cambi telefono.", "Salva le mie preghiere", "Recupera le mie preghiere", "Salva una copia protetta delle tue preghiere.", "Recupera le preghiere senza eliminare quelle presenti.", "Inserisci la password della copia (almeno 12 caratteri).", "Salva la mia copia", "Cerca la mia copia", "File scelto: ", "Cambia password per le nuove copie", "Le copie precedenti mantengono la password originale.", "Aggiunte {p} preghiere e {g} ringraziamenti. I dati precedenti sono conservati.", "Download avviato. Conserva il file fuori dal telefono per evitare perdite."], "de": ["Schütze deine Gebete", "Bewahre Gebete und Dank auch bei Verlust oder Wechsel des Handys.", "Meine Gebete speichern", "Meine Gebete wiederherstellen", "Speichere eine geschützte Kopie deiner Gebete.", "Stelle Gebete wieder her, ohne vorhandene zu löschen.", "Gib das Passwort der Kopie ein (mindestens 12 Zeichen).", "Meine Kopie speichern", "Meine Kopie suchen", "Gewählte Datei: ", "Passwort für neue Kopien ändern", "Ältere Kopien behalten ihr ursprüngliches Passwort.", "{p} Gebete und {g} Danksagungen hinzugefügt. Vorhandene Einträge blieben erhalten.", "Download gestartet. Bewahre die Datei außerhalb des Handys auf."]};
const bkV10Keys=["bkTitle", "bkIntro", "bkExport", "bkImport", "bkSaveHint", "bkRecoverHint", "bkOnce", "bkSaveCopy", "bkFind", "bkChosen", "bkChange", "bkOld", "bkCount", "bkDownloaded"];
for(const c of Object.keys(bkV10))bkV10Keys.forEach((k,i)=>dict[c][k]=bkV10[c][i]);
let bkMode=null,bkSelected=null,bkChanging=false;
const bkFirst=()=>bkChanging||pilotPrefs.getItem("backup-created-v10")!=="1";
const bkAllowed=()=>!!pilotSession&&!pilotQuick&&!pilotBusy;
function bkReset(){bkMode=null;bkSelected=null;bkChanging=false;$("bkChosen").textContent="";for(const id of ['bkPassword','bkConfirm','bkFile'])$(id).value='';$('bkPanel').hidden=true;$('bkStatus').textContent='';}
function bkRender(){if(!bkMode)return;const exp=bkMode==='export';$('bkHelp').textContent=t(exp?(bkFirst()?'bkCreateHelp':'bkOnce'):'bkRestoreHelp');$('bkConfirmWrap').hidden=!exp||!bkFirst();$('bkExecute').textContent=t(exp?'bkSaveCopy':'bkImport');$('bkExecute').hidden=!exp&&!bkSelected;$('bkPasswordWrap').hidden=!exp&&!bkSelected;$('bkFind').hidden=exp;$('bkChange').hidden=!exp||bkFirst();$('bkOld').hidden=!bkChanging;$('bkChosen').textContent=bkSelected?t('bkChosen')+bkSelected.name:'';}
function bkOpen(mode){bkMode=mode;bkRender();$('bkPanel').hidden=false;if(mode==='export')$('bkPassword').focus();}
$('bkExport').onclick=()=>{if(!bkAllowed())return;bkReset();bkOpen('export');};
$('bkImport').onclick=()=>{if(!bkAllowed())return;bkReset();bkOpen('import');};
$('bkFind').onclick=()=>{$('bkFile').click();};
$('bkChange').onclick=()=>{bkChanging=true;$('bkPassword').value='';bkRender();};
$('bkFile').onchange=()=>{if(!bkAllowed())return;const f=$('bkFile').files[0];if(!f)return;if(f.size>MPBackup.LIMIT){$('bkStatus').textContent=t('bkTooLarge');return;}bkSelected=f;bkRender();$('bkPassword').focus();};
$('bkCancel').onclick=bkReset;
$('bkExecute').onclick=async()=>{
 if(!bkAllowed()||!bkMode)return;const mode=bkMode,file=bkSelected,p=$('bkPassword').value,q=$('bkConfirm').value;
 if(Array.from(p).length<12||p.length>1024){$('bkStatus').textContent=t('bkInvalid');return;}
 if(mode==='export'&&bkFirst()&&p!==q){$('bkStatus').textContent=t('bkMismatch');return;}
 $('bkPassword').value='';$('bkConfirm').value='';pilotBusy=true;$('pilotApp').inert=true;
 let msg='bkError',counts=null;
 try{
  const current=pilotSession.records;
  if(mode==='export'){
   const b=await MPBackup.create(current,p);const url=URL.createObjectURL(new Blob([JSON.stringify(b)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='mis-plegarias-respaldo-'+new Date().toLocaleDateString('sv-SE')+'-'+new Date().toTimeString().slice(0,8).replace(/:/g,'-')+'.json';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);pilotPrefs.setItem('backup-created-v10','1');msg='bkDownloaded';
  }else{
   if(!file||file.size>MPBackup.LIMIT)throw Error('Invalid file');const incoming=await MPBackup.read(JSON.parse(await file.text()),p);const merged=MPBackup.merge(current,incoming);
   if(merged.prayers.length===current.prayers.length&&merged.gratitudes.length===current.gratitudes.length){msg='bkNoChange';}
   else if(confirm(t('bkAsk'))){await pilotSession.save({...merged,pin:pilotPin});entries=merged.prayers;gratitudes=merged.gratitudes;counts={p:merged.prayers.length-current.prayers.length,g:merged.gratitudes.length-current.gratitudes.length};msg='bkCount';}else{msg='';}
  }
  bkReset();
 }catch(e){console.error('Backup:',e.name);}
 finally{pilotBusy=false;pilotLast=Date.now();$('pilotApp').inert=!pilotSession;$('bkStatus').textContent=msg?(counts?t(msg).replace('{p}',counts.p).replace('{g}',counts.g):t(msg)):'';}
};
const bkOriginalScrub=pilotScrub;pilotScrub=function(){bkReset();bkOriginalScrub();};
const bkOriginalTranslate=translate;translate=function(){bkOriginalTranslate();bkRender();};translate();


;

const sec270BeforeTranslate=translate;
translate=function(){sec270BeforeTranslate();pilotPinRender();pilotStatus(sec270Status);sec270SetNotice(sec270Notice);if(pilotPin)$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);};
translate();

;

const reveal286={es:'Mostrar contraseña',en:'Show password',pt:'Mostrar senha',fr:'Afficher le mot de passe',it:'Mostra password',de:'Passwort anzeigen'};
for(const l of Object.keys(reveal286))dict[l].showPassword286=reveal286[l];
for(const c of document.querySelectorAll('[data-reveal]'))c.addEventListener('change',()=>{$(c.dataset.reveal).type=c.checked?'text':'password';});
const clearBefore286=pilotClearSecrets;
// pilotClearSecrets is const, so reset presentation on transitions and when fields are emptied.
const gate286=$('pilotGate');
function hideSecrets286(){for(const c of document.querySelectorAll('[data-reveal]')){c.checked=false;$(c.dataset.reveal).type='password';}}
const observer286=new MutationObserver(hideSecrets286);
for(const section of gate286.querySelectorAll('section'))observer286.observe(section,{attributes:true,attributeFilter:['hidden']});
observer286.observe(gate286,{attributes:true,attributeFilter:['hidden']});
$('gateLanguage').onchange=e=>{preference=e.target.value;pilotPrefs.setItem('mp-language',preference);translate();};
const translateBefore286=translate;translate=function(){translateBefore286();$('gateLanguage').value=preference;};translate();

;

function releaseReadLegacy(){return {prayers:[],gratitudes:[]};}
const migrationWords={
 es:['¿Copiar {p} plegarias y {g} agradecimientos anteriores a la nueva bóveda? Los originales se conservarán.','Hay registros anteriores sin cifrar en el navegador. Esta versión no los elimina. No borres datos hasta verificar una copia de seguridad cifrada.','Los datos locales pueden perderse si se borran los datos del navegador. Conservá un respaldo cifrado y tu código de recuperación.'],
 en:['Copy {p} existing prayers and {g} thanksgivings into the new vault? The originals will be kept.','Unencrypted legacy records remain in the browser. This version does not delete them. Do not erase data until you verify an encrypted backup.','Local data may be lost if browser data is cleared. Keep an encrypted backup and your recovery code.'],
 pt:['Copiar {p} orações e {g} agradecimentos anteriores para o novo cofre? Os originais serão mantidos.','Há registros anteriores sem criptografia no navegador. Esta versão não os exclui. Não apague dados antes de verificar um backup criptografado.','Os dados locais podem ser perdidos ao limpar o navegador. Guarde um backup criptografado e seu código de recuperação.'],
 fr:['Copier {p} prières et {g} remerciements existants dans le nouveau coffre ? Les originaux seront conservés.','Des données anciennes non chiffrées restent dans le navigateur. Cette version ne les supprime pas. Ne les effacez pas avant de vérifier une sauvegarde chiffrée.','Les données locales peuvent être perdues si les données du navigateur sont effacées. Conservez une sauvegarde chiffrée et votre code de récupération.'],
 it:['Copiare {p} preghiere e {g} ringraziamenti precedenti nella nuova cassaforte? Gli originali saranno conservati.','Nel browser rimangono dati precedenti non cifrati. Questa versione non li elimina. Non cancellare dati prima di verificare un backup cifrato.','I dati locali possono andare persi cancellando i dati del browser. Conserva un backup cifrato e il codice di recupero.'],
 de:['{p} vorhandene Gebete und {g} Danksagungen in den neuen Tresor kopieren? Die Originale bleiben erhalten.','Unverschlüsselte Altdaten befinden sich noch im Browser. Diese Version löscht sie nicht. Lösche keine Daten, bevor eine verschlüsselte Sicherung geprüft wurde.','Lokale Daten können beim Löschen der Browserdaten verloren gehen. Bewahre eine verschlüsselte Sicherung und deinen Wiederherstellungscode auf.']};
for(const l of Object.keys(migrationWords)){const [a,b,c]=migrationWords[l];Object.assign(dict[l],{migrationAsk:a,migrationNotice:b,aboutWarning:c});}
const previewWarnings={"es": "Versión BETA · Evaluación. Usá datos no sensibles hasta completar las pruebas.", "en": "BETA · Evaluation. Use non-sensitive data until testing is complete.", "pt": "Versão BETA · Avaliação. Use dados não sensíveis até concluir os testes.", "fr": "Version BÊTA · Évaluation. Utilisez des données non sensibles jusqu’à la fin des tests.", "it": "Versione BETA · Valutazione. Usa dati non sensibili fino al termine dei test.", "de": "BETA · Testversion. Verwende bis zum Abschluss der Tests keine sensiblen Daten."};
function releaseNotice(){for(const e of document.querySelectorAll('.releasePreviewNotice')){e.hidden=releaseOrigin;e.textContent=previewWarnings[lang]||previewWarnings.es;}const n=$('releaseLegacyNotice');let exists=false;try{exists=releaseOrigin&&(localStorage.getItem('mp-prayers')!==null||localStorage.getItem('mp-gratitudes')!==null);}catch{exists=releaseOrigin;}n.hidden=!exists;n.textContent=t('migrationNotice');}
function releaseShareMessage(){const e=entries.find(x=>x.id===selected);return e?e.text+($('shareInvitation').checked?'\n\n'+t('name')+' — '+recommendationUrl:''):'';}
function releaseShareUpdate(){$('shareText').textContent=releaseShareMessage();$('shareSend').disabled=!$('shareConsent').checked;}
function releaseShareClear(){$('sharePreview').classList.add('hidden');$('shareText').textContent='';$('shareConsent').checked=false;$('shareInvitation').checked=false;$('shareSend').disabled=true;}
$('shareOpen').onclick=()=>{if(!pilotSession||pilotQuick||pilotBusy)return;releaseShareClear();$('sharePreview').classList.remove('hidden');releaseShareUpdate();};
$('shareClose').onclick=releaseShareClear;$('shareInvitation').onchange=releaseShareUpdate;$('shareConsent').onchange=releaseShareUpdate;
$('shareSend').onclick=async()=>{if(!pilotSession||pilotQuick||pilotBusy||$('sharePreview').classList.contains('hidden')||!$('shareConsent').checked)return;const text=releaseShareMessage();if(!text)return;try{if(navigator.share){await navigator.share({text});}else if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(text);alert(t('shareCopied'));}else alert(t('shareFail'));}catch(e){if(e.name!=='AbortError')alert(t('shareFail'));}};
const releaseBeforeRender=renderDetail;renderDetail=function(){releaseShareClear();releaseBeforeRender();};
const releaseBeforeScrub=pilotScrub;pilotScrub=function(){releaseShareClear();releaseBeforeScrub();};
const releaseBeforeTranslate=translate;translate=function(){releaseBeforeTranslate();releaseNotice();if(!$('sharePreview').classList.contains('hidden'))releaseShareUpdate();};translate();
if(releaseOrigin&&'serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js').catch(e=>console.error('Offline:',e.name));

;
const release304Words={
 es:['Autoría','Bóveda preparada y verificada. Guardá la tarjeta y confirmá el código para guardar la bóveda.','No se pudo guardar la bóveda. Conservá la tarjeta y volvé a intentar.'],
 en:['Author','Vault prepared and verified. Save the card and confirm the code to save the vault.','Could not save the vault. Keep the card and try again.'],
 pt:['Autoria','Cofre preparado e verificado. Guarde o cartão e confirme o código para salvar o cofre.','Não foi possível salvar o cofre. Guarde o cartão e tente novamente.'],
 fr:['Auteur','Coffre préparé et vérifié. Conservez la carte et confirmez le code pour enregistrer le coffre.','Impossible d’enregistrer le coffre. Conservez la carte et réessayez.'],
 it:['Autore','Cassaforte preparata e verificata. Conserva la scheda e conferma il codice per salvare la cassaforte.','Impossibile salvare la cassaforte. Conserva la scheda e riprova.'],
 de:['Autor','Tresor vorbereitet und geprüft. Bewahre die Karte auf und bestätige den Code, um den Tresor zu speichern.','Tresor konnte nicht gespeichert werden. Bewahre die Karte auf und versuche es erneut.']};
for(const l of Object.keys(release304Words)){const [a,b,c]=release304Words[l];Object.assign(dict[l],{creditLabel304:a,vaultPrepared304:b,vaultSaveError304:c});}
sec270Keys.vaultPrepared304='vaultPrepared304';sec270Keys.vaultSaveError304='vaultSaveError304';
translate();


// Enable sharing only from the intended published beta.
const betaPublished=location.origin==='https://1957roberto.github.io' && location.pathname.startsWith('/mis-plegarias-beta/');
if(!betaPublished){for(const id of ['recommendShare','recommendCopy'])$(id).disabled=true;$('recommendWhatsApp').removeAttribute('href');$('recommendWhatsApp').setAttribute('aria-disabled','true');}
if(location.protocol==='https:'&&'serviceWorker' in navigator)navigator.serviceWorker.register('./sw.js').catch(e=>console.error('Offline:',e.name));

// Optional protection: free records are local, not encrypted.
const welcomeWords={
es:['¡Bienvenido!','Un lugar para guardar tus peticiones, recordar las respuestas de Dios y expresar tu gratitud.','Comenzar','Sin contraseña, quien tenga acceso al dispositivo podría leer tus registros. Activá la protección desde Configuración.','Activar protección cifrada'],
en:['Welcome!','A place to keep your prayers, remember God’s answers and express gratitude.','Begin','Without a password, anyone with access to your device may read your records. Enable protection in Settings.','Enable encrypted protection'],
pt:['Bem-vindo!','Um lugar para guardar seus pedidos, lembrar as respostas de Deus e expressar gratidão.','Começar','Sem senha, quem tiver acesso ao dispositivo poderá ler seus registros. Ative a proteção nas configurações.','Ativar proteção criptografada'],
fr:['Bienvenue !','Un espace pour garder vos prières, vous souvenir des réponses de Dieu et exprimer votre gratitude.','Commencer','Sans mot de passe, toute personne ayant accès à votre appareil pourrait lire vos données. Activez la protection dans les paramètres.','Activer la protection chiffrée'],
it:['Benvenuto!','Uno spazio per custodire le tue preghiere, ricordare le risposte di Dio ed esprimere gratitudine.','Inizia','Senza password, chi accede al dispositivo potrebbe leggere i tuoi dati. Attiva la protezione nelle impostazioni.','Attiva la protezione cifrata'],
de:['Willkommen!','Ein Ort für deine Gebete, Gottes Antworten und deine Dankbarkeit.','Beginnen','Ohne Passwort können Personen mit Gerätezugriff deine Einträge lesen. Aktiviere den Schutz in den Einstellungen.','Verschlüsselung aktivieren']};
for(const l of Object.keys(welcomeWords))['welcomeTitle','welcomeText','welcomeStart','freeNotice','enableVault'].forEach((k,i)=>dict[l][k]=welcomeWords[l][i]);
function enterFree(session){pilotEnter(session);$('freeSecurity').hidden=false;document.querySelector('#pilotApp [data-i=sec270_50]').hidden=true;$('pilotPinSettings').hidden=false;$('pilotLock').hidden=true;$('cancelEnable').hidden=true;}
$('welcomeStart').onclick=()=>pilotRun(async()=>{await MPVaultStore.createFree();enterFree(await MPVaultStore.openFree());},'No se pudo crear la bóveda. Si ya existe, recargá el archivo para abrirla.');
$('enableVault').onclick=()=>{if(!pilotSession?.free||pilotBusy)return;pilotSession.close();pilotSession=null;pilotScrub();$('cancelEnable').hidden=false;pilotView('pilotSetup');pilotStatus('');};
$('cancelEnable').onclick=()=>pilotRun(async()=>{pilotClearSecrets();pilotPrepared=null;pilotRecovery='';$('pilotRecoveryCode').textContent='';enterFree(await MPVaultStore.openFree());},'No se pudo desbloquear: contraseña incorrecta o problema con la bóveda.');
translate();

const freePinWords={
es:['Código de acceso personal','Bóveda cifrada','El PIN limita el acceso desde la aplicación, pero no cifra tus registros.','Protegé tus registros con una contraseña y un código de recuperación.','Crear una bóveda','Guardá este código de recuperación del PIN en privado.','¿Guardaste el código de recuperación?','Introducí el código de recuperación del PIN.','Código incorrecto.','Esperá cinco minutos antes de volver a intentar.'],
en:['Personal access code','Encrypted vault','The PIN restricts access through the app but does not encrypt records.','Protect your records with a password and recovery code.','Create a vault','Keep this PIN recovery code private.','Have you saved the recovery code?','Enter your PIN recovery code.','Incorrect code.','Wait five minutes before trying again.'],
pt:['Código de acesso pessoal','Cofre criptografado','O PIN limita o acesso pelo aplicativo, mas não criptografa os registros.','Proteja seus registros com senha e código de recuperação.','Criar um cofre','Guarde este código de recuperação do PIN em privado.','Você guardou o código de recuperação?','Digite o código de recuperação do PIN.','Código incorreto.','Aguarde cinco minutos antes de tentar novamente.'],
fr:['Code d’accès personnel','Coffre chiffré','Le PIN limite l’accès dans l’application mais ne chiffre pas les données.','Protégez vos données avec un mot de passe et un code de récupération.','Créer un coffre','Conservez ce code de récupération du PIN en privé.','Avez-vous conservé le code de récupération ?','Saisissez le code de récupération du PIN.','Code incorrect.','Attendez cinq minutes avant de réessayer.'],
it:['Codice di accesso personale','Cassaforte cifrata','Il PIN limita l’accesso nell’app ma non cifra i dati.','Proteggi i dati con una password e un codice di recupero.','Crea una cassaforte','Conserva in privato questo codice di recupero del PIN.','Hai conservato il codice di recupero?','Inserisci il codice di recupero del PIN.','Codice errato.','Attendi cinque minuti prima di riprovare.'],
de:['Persönlicher Zugangscode','Verschlüsselter Tresor','Die PIN beschränkt den App-Zugang, verschlüsselt aber keine Einträge.','Schütze deine Einträge mit Passwort und Wiederherstellungscode.','Tresor erstellen','Bewahre diesen PIN-Wiederherstellungscode privat auf.','Hast du den Wiederherstellungscode gespeichert?','Gib den PIN-Wiederherstellungscode ein.','Falscher Code.','Warte fünf Minuten vor dem nächsten Versuch.']};
for(const l of Object.keys(freePinWords))['personalHeading','vaultHeading','freePinExplain','vaultExplain','enableVault','freeRecoverySave','freeRecoveryConfirm','freeRecoveryAsk','freeRecoveryWrong','freeWait'].forEach((k,i)=>dict[l][k]=freePinWords[l][i]);
let freeCooldown=0;try{freeCooldown=Number(localStorage.getItem(preferenceKey('free-pin-until')))||0;}catch{}
function freeLock(session){pilotSession=session;pilotPin=checkPinConfig(session.records.pin);pilotQuick=true;pilotScrub();$('pilotPinInput').maxLength=pilotPin.length;$('pilotPinHint').textContent=sec270('Introducí tu PIN de {n} dígitos.',pilotPin.length);$('pilotPinFull').hidden=true;pilotView('pilotPinGate');pilotStatus('Sesión bloqueada.');}
const previousQuick=pilotQuickLock;pilotQuickLock=function(){if(pilotSession?.free&&!pilotBusy&&!pilotQuick&&pilotPin)freeLock(pilotSession);else previousQuick();};$('pilotQuickLock').onclick=pilotQuickLock;
const previousForgot=$('forgotPinQuick').onclick;$('forgotPinQuick').onclick=async()=>{if(!pilotSession?.free)return previousForgot();if(pilotBusy||Date.now()<freeCooldown)return;await recoverFreePin();};
const previousPinRender=pilotPinRender;pilotPinRender=function(){previousPinRender();const free=!!pilotSession?.free;document.querySelector('[data-i="sec270_42"]').textContent=t(free?'freePinExplain':'sec270_42');$('forgotPinSettings').hidden=free||!pilotPin;$('pilotPinFull').hidden=free;};
const previousTranslateFree=translate;translate=function(){previousTranslateFree();pilotPinRender();};translate();

// Recovery presentation; no changes to vault encryption.
const recoveryUI = {"es": ["Copiar código de recuperación", "Código copiado.", "No se pudo copiar. Seleccioná el código manualmente.", "Renovar código de recuperación del PIN", "Guardé el código", "Recuperar PIN", "Código de recuperación del PIN", "Nuevo PIN", "Confirmar nuevo PIN", "El código anterior dejará de funcionar al confirmar."], "en": ["Copy recovery code", "Code copied.", "Unable to copy. Select the code manually.", "Renew PIN recovery code", "I saved the code", "Recover PIN", "PIN recovery code", "New PIN", "Confirm new PIN", "The old code will stop working after confirmation."], "pt": ["Copiar código de recuperação", "Código copiado.", "Não foi possível copiar. Selecione o código manualmente.", "Renovar código de recuperação do PIN", "Guardei o código", "Recuperar PIN", "Código de recuperação do PIN", "Novo PIN", "Confirmar novo PIN", "O código anterior deixará de funcionar após a confirmação."], "fr": ["Copier le code de récupération", "Code copié.", "Impossible de copier. Sélectionnez le code manuellement.", "Renouveler le code de récupération du PIN", "J’ai conservé le code", "Récupérer le PIN", "Code de récupération du PIN", "Nouveau PIN", "Confirmer le nouveau PIN", "L’ancien code cessera de fonctionner après confirmation."], "it": ["Copia codice di recupero", "Codice copiato.", "Impossibile copiare. Seleziona il codice manualmente.", "Rinnova codice di recupero del PIN", "Ho conservato il codice", "Recupera PIN", "Codice di recupero del PIN", "Nuovo PIN", "Conferma nuovo PIN", "Il vecchio codice non funzionerà più dopo la conferma."], "de": ["Wiederherstellungscode kopieren", "Code kopiert.", "Kopieren nicht möglich. Code manuell auswählen.", "PIN-Wiederherstellungscode erneuern", "Ich habe den Code gespeichert", "PIN wiederherstellen", "PIN-Wiederherstellungscode", "Neue PIN", "Neue PIN bestätigen", "Der alte Code ist nach Bestätigung ungültig."]};
for(const l of Object.keys(recoveryUI))['rCopy','rCopied','rCopyFail','rRenew','rSaved','rRecover','rCode','rNew','rConfirm','rWarning'].forEach((k,i)=>dict[l][k]=recoveryUI[l][i]);
const rd=$('pinRecoveryDialog');
function rButton(label,fn){const b=document.createElement('button');b.type='button';b.className='btn';b.textContent=t(label);b.onclick=fn;return b;}
function rText(tag,text){const e=document.createElement(tag);e.textContent=text;rd.append(e);return e;}
function rInput(label,mode='text'){const l=rText('label',t(label));const e=document.createElement('input');e.type='password';e.inputMode=mode;e.autocomplete='off';l.append(e);return e;}
async function rCopy(code,status){try{await navigator.clipboard.writeText(code);status.textContent=t('rCopied');}catch{status.textContent=t('rCopyFail');}}
function rDialog(build){return new Promise(resolve=>{rd.replaceChildren();let value=false;rd.onclose=()=>{rd.replaceChildren();resolve(value);};const finish=v=>{value=v;rd.close();};build(finish);rd.showModal();});}
function showPinRecoveryCard(code){return rDialog(finish=>{rText('h2',t('rCode'));rText('p',t('freeRecoverySave'));rText('p',t('rWarning'));const display=rText('p',code);display.id='pinRecoveryDisplay';const status=rText('p','');rd.append(rButton('rCopy',()=>rCopy(code,status)),rButton('rSaved',()=>finish(true)),rButton('cancel',()=>finish(false)));});}
async function recoverFreePin(){if(!pilotQuick||!pilotSession?.free||pilotBusy)return;pilotBusy=true;try{const result=await rDialog(finish=>{rText('h2',t('rRecover'));const code=rInput('rCode');const pin=rInput('rNew','numeric');const again=rInput('rConfirm','numeric');rd.append(rButton('save',()=>finish({code:code.value,pin:pin.value,again:again.value})),rButton('cancel',()=>finish(false)));});if(!result)return;if(!pilotPin.recovery||await pinHash(result.code.trim().toLowerCase(),pilotPin.salt)!==pilotPin.recovery){pilotStatus(t('freeRecoveryWrong'));return;}if(!pinValid(result.pin,result.pin.length)||result.pin!==result.again){pilotStatus(sec270('Introducí dos PIN iguales de la longitud elegida.'));return;}const next=await pinMake(result.pin,result.pin.length);const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));next.recovery=await pinHash(code,next.salt);if(!await showPinRecoveryCard(code))return;const records=pilotSession.records;records.pin=next;await pilotSession.save(records);enterFree(pilotSession);pilotStatus('');}catch{pilotStatus(t('storageError'));}finally{pilotBusy=false;}}
const renew=rButton('rRenew',async()=>{if(!pilotSession?.free||pilotQuick||pilotBusy||!pilotPin)return;pilotBusy=true;try{const old=await rDialog(finish=>{rText('h2',t('rRenew'));const input=rInput('sec270_46','numeric');rd.append(rButton('sec270_49',()=>finish(input.value)),rButton('cancel',()=>finish(false)));});if(!old)return;if(!await pinMatches(old,pilotPin)){sec270SetNotice('PIN incorrecto.');return;}const code=pinHex(crypto.getRandomValues(new Uint8Array(16)));const next={...pilotPin,recovery:await pinHash(code,pilotPin.salt)};if(!await showPinRecoveryCard(code))return;const records=pilotSession.records;records.pin=next;await pilotSession.save(records);pilotPin=next;sec270SetNotice('Configuración guardada.');}catch{sec270SetNotice('No se pudo guardar la configuración.');}finally{pilotBusy=false;pilotLast=Date.now();}});renew.id='renewPinRecovery';$('forgotPinSettings').after(renew);
const copyVault=rButton('rCopy',()=>{if(pilotRecovery&&!pilotBusy)rCopy(pilotRecovery,copyStatus);});const copyStatus=document.createElement('p');copyStatus.setAttribute('role','status');$('printRecovery').before(copyVault,copyStatus);
const rOldRender=pilotPinRender;pilotPinRender=function(){rOldRender();renew.hidden=!pilotSession?.free||!pilotPin;};const rOldTranslate=translate;translate=function(){rOldTranslate();renew.textContent=t('rRenew');copyVault.textContent=t('rCopy');copyStatus.textContent='';};translate();
