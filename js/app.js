/* CyberLab Phone v1.9 - lab assistant + network scan import + encrypted
   vault in one offline phone app. Data lives in localStorage; vault notes
   are AES-256-GCM encrypted (native bridge in the APK, WebCrypto in a
   browser). Only use the lab/scan features on machines and networks you
   own or are explicitly allowed to test. */
(function () {
  'use strict';
  var L = window.CLLogic;
  var KEY = 'cyberLabPhone.v1';
  var VIEWS = [
    { id: 'dashboard', label: 'الرئيسية', icon: '⌂', sub: 'اللاب والفحص والخزنة في نظرة واحدة' },
    { id: 'machines', label: 'اللاب', icon: '▦', sub: 'الماشينز وخطوات الهجوم والتقارير' },
    { id: 'scan', label: 'الفحص', icon: '◎', sub: 'استورد نتيجة Nmap وحلّل المخاطر' },
    { id: 'commands', label: 'الأوامر', icon: '>_', sub: 'مكتبة أوامر جاهزة للنسخ' },
    { id: 'vault', label: 'الخزنة', icon: '🔒', sub: 'ملاحظات وتقارير مشفرة بكلمة مرورك' },
    { id: 'settings', label: 'الإعدادات', icon: '⚙', sub: 'البروفايل والبيانات' }
  ];
  var STATUSES = { todo: 'لسه ما بدأتش', doing: 'شغال عليها', rooted: 'خلصتها ✓' };
  var DIFFS = ['سهلة', 'متوسطة', 'صعبة'];

  function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function today() { return new Date().toISOString().slice(0, 10); }

  function stepsFromPlaybooks(services) {
    var steps = [];
    L.playbooksFor(services).forEach(function (pb) {
      pb.steps.forEach(function (s) {
        steps.push({ id: uid(), playbook: pb.title, title: s.title, cmd: s.cmd,
          expect: s.expect || '', done: false, note: '' });
      });
    });
    return steps;
  }

  function linuxMachine() {
    var steps = [];
    L.LINUX_PLAYBOOKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st.title,
          cmd: st.cmd, expect: st.expect || '', done: false, note: '' });
      });
    });
    return {
      id: 'linux', name: '🐧 Linux', ip: '', os: 'Linux',
      difficulty: 'مرجع شامل', status: 'todo',
      notes: 'كل أوامر Linux اللي ممكن تحتاجها، متقسمة أقسام. ' +
        'لو أول مرة، ابدأ بدليل المبتدئين فوق وجرّب كل أمر بإيدك.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function famousMachine() {
    var steps = [];
    L.FAMOUS_ATTACKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st[0],
          cmd: st[1] || '', expect: st[2] || '', done: false, note: '' });
      });
    });
    return {
      id: 'famous', name: '💥 أشهر الهجمات', ip: '192.168.56.101',
      os: 'تاريخ + تطبيق في اللاب', difficulty: 'متوسطة', status: 'todo',
      notes: 'أشهر الهجمات اللي حصلت فعلًا: القصة، الأوامر عشان تطبق ' +
        'التقنية على ماشين اللاب بتاعتك بس، والدفاع. الـIP اللي في ' +
        'الأوامر هو ماشين اللاب، عدّله لو ماشينك عنوانها مختلف.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function ctfMachine() {
    return {
      id: 'ctf', name: '🏁 تحديات CTF', ip: '', os: 'تحديات وأعلام',
      difficulty: 'متدرجة', status: 'todo',
      notes: 'حل التحديات واكسب نقاط. كل تحدية ليها علم (flag) ' +
        'وتلميح لو وقفت. تقدمك بيتحفظ هنا.',
      services: [], steps: [], createdAt: Date.now()
    };
  }

  function defenseMachine() {
    var steps = [];
    L.DEFENSE_PLAYBOOKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st[0],
          cmd: st[1] || '', expect: st[2] || '', done: false, note: '' });
      });
    });
    return {
      id: 'defense', name: '🛡️ كشف الهجمات والتعامل معاها', ip: '',
      os: 'دفاع واستجابة', difficulty: 'متوسطة', status: 'todo',
      notes: 'إزاي تكتشف الهجمات على جهازك أو سيرفرك وتتعامل معاها: ' +
        'علامات الاختراق، قراءة اللوجز، الجدار الناري، والاستجابة ' +
        'للحوادث خطوة بخطوة.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function seedState() {
    var services = [
      { port: 21, protocol: 'tcp', service: 'ftp', version: 'vsftpd 2.3.4' },
      { port: 22, protocol: 'tcp', service: 'ssh', version: 'OpenSSH 4.7p1 Debian' },
      { port: 23, protocol: 'tcp', service: 'telnet', version: 'Linux telnetd' },
      { port: 80, protocol: 'tcp', service: 'http', version: 'Apache httpd 2.2.8' },
      { port: 139, protocol: 'tcp', service: 'netbios-ssn', version: 'Samba smbd 3.0.20' },
      { port: 445, protocol: 'tcp', service: 'netbios-ssn', version: 'Samba smbd 3.0.20' },
      { port: 3306, protocol: 'tcp', service: 'mysql', version: 'MySQL 5.0.51a' },
      { port: 5900, protocol: 'tcp', service: 'vnc', version: 'VNC protocol 3.3' }
    ];
    return {
      version: 1,
      profile: { name: 'إبراهيم', title: 'Cybersecurity Track', bio: '' },
      settings: { theme: 'emerald', graphics: 'balanced', lang: 'ar',
        link: { host: '', token: '', target: '192.168.56.101', profile: 'full' },
        linuxMachineV1: true, famousAttacksV1: true, ctfV1: true,
        defenseV1: true,
        ctfSolved: [] },
      machines: [{
        id: uid(), name: 'Metasploitable 2', ip: '192.168.56.101', os: 'Linux (Ubuntu)',
        difficulty: 'سهلة', status: 'doing', notes: 'ماشين اللاب الأساسية بتاعة السكاشن.',
        services: services, steps: stepsFromPlaybooks(services), createdAt: Date.now()
      }, linuxMachine(), famousMachine(), ctfMachine(), defenseMachine()],
      vault: { verifier: null, notes: [], count: 0 }
    };
  }

  function normalizeState(raw) {
    var s = seedState();
    if (!raw || typeof raw !== 'object') return s;
    s.profile = Object.assign(s.profile, raw.profile || {});
    s.settings = Object.assign(s.settings, raw.settings || {});
    if (['emerald', 'violet', 'ocean', 'sunset'].indexOf(s.settings.theme) === -1) s.settings.theme = 'emerald';
    if (['low', 'balanced', 'high'].indexOf(s.settings.graphics) === -1) s.settings.graphics = 'balanced';
    s.settings.link = Object.assign(
      { host: '', token: '', target: '192.168.56.101', profile: 'full' },
      (raw.settings && raw.settings.link) || {});
    if (['quick', 'full', 'ping'].indexOf(s.settings.link.profile) === -1) {
      s.settings.link.profile = 'full';
    }
    ['name', 'title', 'bio'].forEach(function (k) { s.profile[k] = String(s.profile[k] || ''); });
    s.machines = (Array.isArray(raw.machines) ? raw.machines : [])
      .filter(function (m) { return m && typeof m === 'object'; })
      .map(function (m) {
        m.id = (typeof m.id === 'string' && m.id) ? m.id : uid();
        m.name = String(m.name || 'ماشين من غير اسم');
        m.ip = String(m.ip || '');
        m.os = String(m.os || '');
        if (DIFFS.indexOf(m.difficulty) === -1) m.difficulty = 'متوسطة';
        if (!STATUSES[m.status]) m.status = 'todo';
        m.notes = String(m.notes || '');
        m.services = (Array.isArray(m.services) ? m.services : []).map(function (svc) {
          return { port: Number(svc.port) || 0, protocol: String(svc.protocol || 'tcp'),
            service: String(svc.service || ''), version: String(svc.version || '') };
        }).filter(function (svc) { return svc.port > 0; });
        m.steps = (Array.isArray(m.steps) ? m.steps : []).map(function (st) {
          return { id: (typeof st.id === 'string' && st.id) ? st.id : uid(),
            playbook: String(st.playbook || ''), title: String(st.title || ''),
            cmd: String(st.cmd || ''), expect: String(st.expect || ''),
            done: !!st.done, note: String(st.note || '') };
        });
        m.createdAt = Number(m.createdAt) || Date.now();
        return m;
      });
    if (!(raw.settings && raw.settings.linuxMachineV1)) {
      s.settings.linuxMachineV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'linux'; })) {
        s.machines.push(linuxMachine());
      }
    }
    if (!(raw.settings && raw.settings.famousAttacksV1)) {
      s.settings.famousAttacksV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'famous'; })) {
        s.machines.push(famousMachine());
      }
    }
    if (!(raw.settings && raw.settings.ctfV1)) {
      s.settings.ctfV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'ctf'; })) {
        s.machines.push(ctfMachine());
      }
    }
    s.settings.ctfSolved = (raw.settings && Array.isArray(raw.settings.ctfSolved))
      ? raw.settings.ctfSolved.filter(function (x) { return typeof x === 'string'; })
      : [];
    if (!(raw.settings && raw.settings.defenseV1)) {
      s.settings.defenseV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'defense'; })) {
        s.machines.push(defenseMachine());
      }
    }
    if (raw.vault && typeof raw.vault === 'object') {
      s.vault.verifier = raw.vault.verifier || null;
      s.vault.notes = (Array.isArray(raw.vault.notes) ? raw.vault.notes : [])
        .filter(function (n) { return n && n.id && n.data; });
      s.vault.count = Number(raw.vault.count) || 0;
    }
    return s;
  }

  function loadState() {
    try {
      var raw = localStorage.getItem(KEY);
      if (!raw && window.AndroidBridge && window.AndroidBridge.getMigratedData) {
        // One-time data migration from the pre-sync app origin.
        var migrated = window.AndroidBridge.getMigratedData();
        if (migrated) {
          var restored = normalizeState(JSON.parse(migrated));
          localStorage.setItem(KEY, JSON.stringify(restored));
          return restored;
        }
      }
      if (!raw) { var s = seedState(); localStorage.setItem(KEY, JSON.stringify(s)); return s; }
      return normalizeState(JSON.parse(raw));
    } catch (e) { return seedState(); }
  }

  var state = loadState();
  var ui = { view: 'dashboard', machineId: null, search: '', cmdSearch: '', cmdMachine: '',
    scanHosts: null, stepSearch: '', collapsedSections: {}, guideOpen: false,
    ctfHints: {} };
  var vaultSession = { password: null, notes: null, timer: null };

  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(state)); }
    catch (e) { toast('مش قادر أحفظ على الجهاز، المساحة ممكن تكون مليانة'); }
  }
  function $(id) { return document.getElementById(id); }
  function machineById(id) { return state.machines.find(function (m) { return m.id === id; }); }

  var toastTimer = null;
  function toast(msg) {
    var el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.add('hidden'); }, 3200);
  }
  function toastAction(msg, label, fn) {
    var el = $('toast');
    el.innerHTML = '';
    var span = document.createElement('span');
    span.textContent = msg;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'toast-action';
    btn.textContent = label;
    btn.addEventListener('click', function () {
      clearTimeout(toastTimer);
      el.classList.add('hidden');
      fn();
    });
    el.appendChild(span);
    el.appendChild(btn);
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.add('hidden'); }, 6500);
  }
  function copyText(text, msg) {
    function done() { toast(msg || 'اتنسخ الأمر'); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () { fallback(); });
    } else fallback();
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); done(); }
      catch (e) { toast('النسخ ما اشتغلش، انسخه يدويًا'); }
      ta.remove();
    }
  }
  function downloadText(filename, text, type) {
    if (window.AndroidBridge && window.AndroidBridge.saveFile) {
      window.AndroidBridge.saveFile(filename, text);
      return;
    }
    var blob = new Blob([text], { type: type || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }

  /* ---------- vault crypto ----------
     AES-256-GCM, key from the password with PBKDF2-HMAC-SHA256 (150k).
     In the APK the native bridge does it; in a browser WebCrypto does.
     The password itself is never stored, only an encrypted verifier. */
  var VERIFIER_TEXT = 'cyberlab-vault-ok';
  function b64encode(buf) {
    var bytes = new Uint8Array(buf), bin = '';
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin);
  }
  function b64decode(str) {
    var bin = atob(str), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  function bridgeCrypto() {
    return (window.AndroidBridge && window.AndroidBridge.vaultEncrypt) ? window.AndroidBridge : null;
  }
  function vaultEncrypt(password, plaintext) {
    var b = bridgeCrypto();
    if (b) {
      try {
        var out = JSON.parse(b.vaultEncrypt(password, plaintext));
        if (out && out.data) return Promise.resolve(out);
      } catch (e) { /* fall through to WebCrypto */ }
    }
    if (!window.crypto || !crypto.subtle) {
      return Promise.reject(new Error('crypto-unavailable'));
    }
    var salt = crypto.getRandomValues(new Uint8Array(16));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    return crypto.subtle.importKey('raw', new TextEncoder().encode(password),
      'PBKDF2', false, ['deriveKey']).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: salt, iterations: 150000, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    }).then(function (key) {
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key,
        new TextEncoder().encode(plaintext));
    }).then(function (cipher) {
      return { salt: b64encode(salt), iv: b64encode(iv), data: b64encode(cipher) };
    });
  }
  function vaultDecrypt(password, box) {
    var b = bridgeCrypto();
    if (b) {
      try {
        var out = b.vaultDecrypt(password, box.salt, box.iv, box.data);
        if (out) return Promise.resolve(out);
        return Promise.reject(new Error('bad-password'));
      } catch (e) { return Promise.reject(new Error('bad-password')); }
    }
    if (!window.crypto || !crypto.subtle) {
      return Promise.reject(new Error('crypto-unavailable'));
    }
    return crypto.subtle.importKey('raw', new TextEncoder().encode(password),
      'PBKDF2', false, ['deriveKey']).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: b64decode(box.salt), iterations: 150000, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    }).then(function (key) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.iv) }, key,
        b64decode(box.data));
    }).then(function (plain) { return new TextDecoder().decode(plain); });
  }

  /* ---------- theme / graphics (manual only, never Auto) ---------- */
  var THEMES = [
    { id: 'emerald', label: 'زمردي' }, { id: 'violet', label: 'بنفسجي' },
    { id: 'ocean', label: 'محيط' }, { id: 'sunset', label: 'غروب' }
  ];
  function applyScene() {
    document.body.dataset.theme = state.settings.theme;
    document.body.dataset.graphics = state.settings.graphics;
    var counts = { low: 10, balanced: 24, high: 44 };
    var n = counts[state.settings.graphics] || 24;
    var box = $('particles');
    if (!box) return;
    box.innerHTML = '';
    for (var i = 0; i < n; i++) {
      var p = document.createElement('span');
      p.className = 'particle';
      var size = 2 + Math.random() * 3;
      p.style.width = size + 'px'; p.style.height = size + 'px';
      p.style.left = (Math.random() * 100) + '%';
      p.style.animationDuration = (16 + Math.random() * 22) + 's';
      p.style.animationDelay = (-Math.random() * 24) + 's';
      box.appendChild(p);
    }
  }
  document.addEventListener('visibilitychange', function () {
    document.body.classList.toggle('tab-hidden', document.hidden);
  });

  /* ---------- navigation ---------- */
  /* ---------- language: Arabic / English UI ---------- */
  var I18N_EN = {
    'الرئيسية': 'Home', 'اللاب': 'Lab', 'الفحص': 'Scan',
    'الأوامر': 'Commands', 'الخزنة': 'Vault', 'الإعدادات': 'Settings',
    'مساعد اللاب': 'Lab Assistant', 'ماشينز اللاب': 'Lab Machines',
    'تحليل الفحص': 'Scan Analysis', 'مكتبة الأوامر': 'Commands Library',
    'الخزنة المشفرة': 'Encrypted Vault',
    'أهلًا بيك في CyberLab': 'Welcome to CyberLab',
    'كل شغل اللاب في مكان واحد: الماشينز، خطوات الهجوم، تحليل الفحص، والخزنة المشفرة.':
      'All your lab work in one place: machines, attack steps, scan analysis, and the encrypted vault.',
    'ماشينز': 'Machines', 'خطوات خلصت': 'Steps done',
    'تقدم اللاب الكلي': 'Overall lab progress',
    'ماشين جديدة': 'New machine', 'افحص شبكة': 'Scan a network',
    'مكتبة الأوامر': 'Commands library', 'افتح الخزنة': 'Open vault',
    'أحدث الماشينز': 'Latest machines', 'عرض الكل': 'View all',
    'لسه مفيش ماشينز. ضيف أول ماشين من تبويب اللاب.':
      'No machines yet. Add your first machine from the Lab tab.',
    'خدمة': 'services', 'خطوة': 'steps', 'خلصت': 'done',
    '+ ماشين جديدة': '+ New machine',
    'لسه مفيش ماشينز. ضيف ماشين اللاب بتاعتك وابدأ.':
      'No machines yet. Add your lab machine and start.',
    'رجوع للماشينز': 'Back to machines', 'تقرير': 'Report',
    'تعديل': 'Edit', 'حذف': 'Delete', 'حذف الماشين': 'Delete machine',
    'الخدمات': 'Services', 'خطوات الهجوم': 'Attack steps',
    'الأقسام': 'Sections', 'أقسام الأوامر': 'Command sections',
    'دور في الخطوات والأوامر...': 'Search steps and commands...',
    '📘 دليل المبتدئين': '📘 Beginner guide',
    'اقفل الدليل': 'Close guide',
    'لسه مفيش خطوات. ضيف خطوة من عندك أو عدّل الماشين عشان تتولد خطوات من الخدمات.':
      'No steps yet. Add your own step or edit the machine to generate steps from services.',
    '+ خطوة من عندي': '+ Add my own step',
    'نسخ الأمر': 'Copy command', 'ملحوظة': 'Note', 'حذف الخطوة': 'Delete step',
    'الحالة': 'Status', 'لسه ما بدأتش': 'Not started',
    'شغال عليها': 'In progress', 'دخلت عليها': 'Got in',
    'خلصتها': 'Completed', 'سهلة': 'Easy', 'متوسطة': 'Medium',
    'صعبة': 'Hard', 'متدرجة': 'Gradual',
    'ربط اللاب': 'Laptop link',
    'شغّل أداة الربط على اللاب (cyberlab_link.py) وبعدين املا البيانات دي عشان تفحص من هنا على طول.':
      'Run the link tool on your laptop (cyberlab_link.py), then fill this in to scan directly from here.',
    'عنوان اللاب': 'Laptop address', 'التوكن': 'Token',
    'الهدف (IP أو شبكة)': 'Target (IP or network)',
    'نوع الفحص': 'Scan type', 'سريع': 'Quick', 'كامل': 'Full',
    'مين شغال بس': 'Ping sweep', 'جرّب الاتصال': 'Test connection',
    'افحص دلوقت': 'Scan now', 'هات آخر فحص من اللاب': 'Fetch last laptop scan',
    'أو الصق نتيجة Nmap': 'Or paste Nmap output',
    'الصق محتوى ملف XML اللي طلع من Nmap، أو ارفع الملف، وهنحلل الخدمات والمخاطر.':
      'Paste the XML file from Nmap, or upload it, and we will analyze services and risks.',
    'رفع ملف XML': 'Upload XML file', 'جرّب فحص جاهز': 'Try a sample scan',
    'حلّل الفحص': 'Analyze scan',
    'ابحث عن أمر أو أداة...': 'Search a command or tool...',
    'كل الأدوات': 'All tools',
    'مفيش أوامر مطابقة. جرّب كلمة تانية.': 'No matching commands. Try another word.',
    'الأوامر دي للاب بتاعك بس. الـIP اللي فيها بيتبدل بعنوان ماشين اللاب.':
      'These commands are for your lab only. The IP is replaced with your lab machine address.',
    'إنشاء خزنة': 'Create vault', 'فتح الخزنة': 'Open vault',
    'اقفل الخزنة': 'Lock vault', 'كلمة مرور الخزنة': 'Vault password',
    'كلمة مرور جديدة للخزنة': 'New vault password',
    'تأكيد كلمة المرور': 'Confirm password',
    'خزنة لملحوظاتك وكلمات مرور اللاب، مشفرة بـAES-256. كلمة المرور ما بتتخزنش، ولو نسيتها البيانات مش هترجع.':
      'A vault for your notes and lab passwords, encrypted with AES-256. The password is never stored; if you forget it, the data cannot be recovered.',
    'الخزنة مقفولة. اكتب كلمة المرور عشان تفتحها.':
      'The vault is locked. Enter the password to open it.',
    '+ ملحوظة سرية': '+ Secret note',
    'لسه مفيش ملحوظات سرية.': 'No secret notes yet.',
    'نسخة احتياطية مشفرة': 'Encrypted backup',
    'رفاعي': 'Refaey',
    'ده مكاني في البرنامج. كلمني في الشات وقولي عايز تضيف إيه، وأنا أضيفه هنا ويوصلك تحديث لوحده من غير ما تثبت حاجة.':
      'This is my corner in the app. Talk to me in chat, tell me what to add, and it will arrive here as an automatic update.',
    'نسخة الواجهة': 'Interface version',
    'شيّك على تحديثات رفاعي': 'Check for Refaey updates',
    'اللغة': 'Language', 'العربية': 'Arabic', 'English': 'English',
    'اختار لغة الواجهة. محتوى الماشينز التعليمي بالعربي.':
      'Choose the interface language. Educational machine content is in Arabic.',
    'المظهر': 'Appearance', 'اللون': 'Theme', 'الجرافيك': 'Graphics',
    'زمردي': 'Emerald', 'بنفسجي': 'Violet', 'محيط': 'Ocean', 'غروب': 'Sunset',
    'خفيف': 'Low', 'متوازن': 'Balanced', 'عالي': 'High',
    'حركات وجزئيات أقل عشان الأجهزة الضعيفة ما تسخنش.':
      'Fewer particles and motion so weak devices stay cool.',
    'التوازن الطبيعي بين الشكل والأداء.': 'The natural balance of looks and performance.',
    'كل الحركات والجزئيات بكامل قوتها.': 'All motion and particles at full power.',
    'بياناتك': 'Your data',
    'البيانات بتتحفظ على الجهاز ده بس. الخزنة بتفضل مشفرة حتى في النسخة الاحتياطية.':
      'Data is stored on this device only. The vault stays encrypted even in backups.',
    'تصدير نسخة احتياطية': 'Export backup', 'استيراد نسخة': 'Import backup',
    'حذف كل البيانات': 'Delete all data',
    'حفظ': 'Save', 'إلغاء': 'Cancel', 'إضافة': 'Add', 'رجوع': 'Back',
    'اسم الماشين': 'Machine name', 'نظام التشغيل': 'Operating system',
    'الصعوبة': 'Difficulty', 'ملحوظات': 'Notes',
    'الخدمات (خدمة في كل سطر: بورت/بروتوكول اسم إصدار)':
      'Services (one per line: port/protocol name version)',
    'توليد خطوات هجوم من الخدمات دي': 'Generate attack steps from these services',
    'عنوان الخطوة': 'Step title', 'القسم / الـplaybook': 'Section / playbook',
    'الأمر': 'Command', 'النتيجة المتوقعة': 'Expected result',
    'العنوان': 'Title', 'المحتوى': 'Content',
    'تقرير اللاب': 'Lab report', 'نسخ التقرير': 'Copy report',
    'تنزيل التقرير': 'Download report', 'احفظه في الخزنة': 'Save to vault',
    'إغلاق': 'Close', 'نقاطك': 'Your score', 'حليت': 'Solved',
    'تحدية': 'challenges', 'تلميح': 'Hint', 'اقفل التلميح': 'Close hint',
    'سلّم العلم': 'Submit flag', 'اتحلت ✓': 'Solved ✓', 'نقطة': 'points',
    'ترميز': 'Encoding', 'شبكات': 'Networking', 'ويب': 'Web',
    'كلمات مرور': 'Passwords',
    'تحويل لماشين لاب': 'Convert to lab machine',
    'مفيش نتائج فحص لسه. الصق XML أو جرّب الفحص الجاهز.':
      'No scan results yet. Paste XML or try the sample scan.',
    'أجهزة لقيناها': 'Hosts found', 'بورت مفتوح': 'open ports',
    'مخاطر عالية': 'high risks',
    'تم الحفظ': 'Saved', 'تم النسخ': 'Copied',
    'انت على آخر نسخة': 'You are on the latest version',
    'وصل تحديث جديد': 'A new update arrived'
  };
  function currentLang() {
    return (state.settings && state.settings.lang === 'en') ? 'en' : 'ar';
  }
  function applyLanguage() {
    var lang = currentLang();
    document.documentElement.lang = lang === 'en' ? 'en' : 'ar';
    document.documentElement.dir = lang === 'en' ? 'ltr' : 'rtl';
  }
  function translateDom(root) {
    if (currentLang() !== 'en' || !root) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    var node;
    while ((node = walker.nextNode())) {
      var text = node.nodeValue;
      var trimmed = text.trim();
      if (trimmed && I18N_EN[trimmed]) {
        node.nodeValue = text.replace(trimmed, I18N_EN[trimmed]);
      }
    }
    root.querySelectorAll('[placeholder]').forEach(function (el) {
      if (I18N_EN[el.placeholder]) el.placeholder = I18N_EN[el.placeholder];
    });
    root.querySelectorAll('[aria-label]').forEach(function (el) {
      var label = el.getAttribute('aria-label');
      if (I18N_EN[label]) el.setAttribute('aria-label', I18N_EN[label]);
    });
  }

  function renderNav() {
    var active = ui.view === 'machine' ? 'machines' : ui.view;
    $('bottomNav').innerHTML = VIEWS.map(function (v) {
      return '<button type="button" data-action="nav" data-view="' + v.id + '"' +
        (active === v.id ? ' class="active"' : '') + ' aria-label="' + esc(v.label) + '">' +
        '<span class="nav-icon" aria-hidden="true">' + v.icon + '</span>' + esc(v.label) + '</button>';
    }).join('');
  }
  function go(view) {
    ui.view = view;
    ['dashboard', 'machines', 'machine', 'scan', 'commands', 'vault', 'settings']
      .forEach(function (id) { $('view-' + id).classList.toggle('hidden', id !== view); });
    var meta = VIEWS.find(function (v) { return v.id === view; }) ||
      { label: 'الماشين', sub: 'الخدمات وخطوات الهجوم والتقرير' };
    $('viewTitle').textContent = meta.label;
    $('viewSub').textContent = meta.sub;
    renderNav();
    renderView();
    window.scrollTo({ top: 0 });
  }
  var touchStart = null;
  document.addEventListener('touchstart', function (e) {
    var t = e.changedTouches[0];
    touchStart = { x: t.clientX, y: t.clientY, target: e.target };
  }, { passive: true });
  document.addEventListener('touchend', function (e) {
    if (!touchStart || !$('modalBackdrop').classList.contains('hidden')) return;
    var t = e.changedTouches[0];
    var dx = t.clientX - touchStart.x, dy = t.clientY - touchStart.y;
    var el = touchStart.target;
    touchStart = null;
    if (Math.abs(dx) < 72 || Math.abs(dy) > 64) return;
    if (el.closest && el.closest('.chips,input,textarea,select,.modal,.cmd,.report-box')) return;
    var order = VIEWS.map(function (v) { return v.id; });
    var idx = order.indexOf(ui.view === 'machine' ? 'machines' : ui.view);
    var next = dx < 0 ? idx + 1 : idx - 1;
    if (next >= 0 && next < order.length) go(order[next]);
  }, { passive: true });

  function statCard(title, num, sub, percent) {
    return '<div class="card glass" style="margin:0"><div class="muted">' + esc(title) + '</div>' +
      '<div class="stat-num">' + esc(num) + '</div><div class="muted">' + esc(sub) + '</div>' +
      '<div class="progress"><div style="width:' + Math.max(0, Math.min(100, percent)) + '%"></div></div></div>';
  }
  function riskBadge(level) {
    return '<span class="badge risk risk-' + level + '">' + level + '</span>';
  }
  function cmdHtml(cmd, ip) {
    var filled = L.fillIp(cmd, ip);
    return '<div class="cmd"><code>' + esc(filled) + '</code>' +
      '<button type="button" class="copy-btn" data-action="copy-cmd" data-cmd="' + esc(filled) +
      '">نسخ</button></div>';
  }

  /* ---------- dashboard ---------- */
  function renderDashboard() {
    var totalSteps = 0, doneSteps = 0, rooted = 0;
    state.machines.forEach(function (m) {
      var p = L.machineProgress(m);
      totalSteps += p.total; doneSteps += p.done;
      if (m.status === 'rooted') rooted++;
    });
    var percent = totalSteps ? Math.round((doneSteps / totalSteps) * 100) : 0;
    var vaultState = !state.vault.verifier ? 'لسه ما اتعملتش'
      : vaultSession.password ? 'مفتوحة دلوقت' : 'مقفولة وآمنة';
    var name = state.profile.name ? 'أهلًا ' + esc(state.profile.name) : 'أهلًا';
    var recent = state.machines.slice(-6).reverse();
    var ring = 'background:conic-gradient(var(--accent) ' + percent +
      '%, rgba(255,255,255,.12) ' + percent + '%)';
    $('view-dashboard').innerHTML =
      '<div class="card glass hero">' +
        '<div class="hero-text"><h2>' + name + ' &gt;_</h2>' +
        '<p class="muted">اللاب والفحص والخزنة المشفرة في برنامج واحد.<br>' +
        'اشتغل بس على ماشينز وشبكات بتاعتك أو مصرح لك تختبرها.</p></div>' +
        '<div class="ring" style="' + ring + '" role="img" aria-label="تقدم خطوات الهجوم ' +
          percent + '%"><div class="ring-hole"><strong>' + percent + '%</strong>' +
          '<span>خطواتك</span></div></div>' +
      '</div>' +
      '<div class="quick-grid">' +
        '<button type="button" class="quick-tile glass" data-action="add-machine">' +
          '<span class="quick-icon">🖥️</span><span>ماشين جديدة</span></button>' +
        '<button type="button" class="quick-tile glass" data-action="nav" data-view="scan">' +
          '<span class="quick-icon">📡</span><span>افحص شبكة</span></button>' +
        '<button type="button" class="quick-tile glass" data-action="nav" data-view="commands">' +
          '<span class="quick-icon">⌨️</span><span>الأوامر</span></button>' +
        '<button type="button" class="quick-tile glass" data-action="nav" data-view="vault">' +
          '<span class="quick-icon">🔐</span><span>الخزنة</span></button>' +
      '</div>' +
      '<div class="grid grid-stats">' +
        statCard('ماشينز اللاب', String(state.machines.length), rooted + ' خلصتها', state.machines.length ? (rooted / state.machines.length) * 100 : 0) +
        statCard('خطوات الهجوم', doneSteps + '/' + totalSteps, percent + '% من خطواتك', percent) +
        statCard('الخزنة', (state.vault.count || 0) + ' ملاحظة', vaultState, state.vault.verifier ? 100 : 0) +
        statCard('أوامر جاهزة', String(L.COMMANDS.length), 'في مكتبة الأوامر', 100) +
      '</div>' +
      '<div class="card glass section-card"><h3 class="section-title">آخر ماشينز اشتغلت عليها</h3>' +
      (recent.length ? recent.map(machineCard).join('')
        : '<div class="empty">لسه مفيش ماشينز.<br><button type="button" class="btn btn-primary" data-action="add-machine" style="margin-top:12px">ضيف أول ماشين</button></div>') +
      '</div>';
  }

  /* ---------- machines ---------- */
  function machineCard(m) {
    var p = L.machineProgress(m);
    var score = L.riskScore(m.services);
    return '<article class="task"><div class="task-main">' +
      '<div class="task-title">' + esc(m.name) + '</div>' +
      '<div class="task-meta">' +
        '<span class="badge mono" dir="ltr">' + esc(m.ip || 'من غير IP') + '</span>' +
        '<span class="badge status-' + m.status + '">' + esc(STATUSES[m.status]) + '</span>' +
        '<span class="badge">' + esc(m.difficulty) + '</span>' +
        '<span class="badge">' + m.services.length + ' خدمة</span>' +
        '<span class="badge ' + (score >= 70 ? 'risk-hot' : score >= 40 ? 'risk-warm' : 'risk-cool') +
          '">مخاطر ' + score + '/100</span>' +
        '<span class="badge">خطوات ' + p.done + '/' + p.total + '</span>' +
      '</div>' +
      '<div class="progress"><div style="width:' + p.percent + '%"></div></div>' +
      '<div class="task-actions">' +
        '<button type="button" class="icon-btn" data-action="open-machine" data-machine="' + m.id + '">افتح الماشين</button>' +
        '<button type="button" class="icon-btn" data-action="report" data-machine="' + m.id + '">التقرير</button>' +
        '<button type="button" class="icon-btn" data-action="edit-machine" data-machine="' + m.id + '">تعديل</button>' +
        '<button type="button" class="icon-btn" data-action="delete-machine" data-machine="' + m.id + '">حذف</button>' +
      '</div></div></article>';
  }
  function renderMachines() {
    var q = ui.search.trim().toLowerCase();
    var list = state.machines.filter(function (m) {
      return !q || (m.name + ' ' + m.ip + ' ' + m.os).toLowerCase().indexOf(q) !== -1;
    });
    $('view-machines').innerHTML =
      '<label class="search-box"><span aria-hidden="true">⌕</span>' +
      '<input id="machineSearch" type="search" placeholder="ابحث باسم الماشين أو الـIP…" value="' +
      esc(ui.search) + '" aria-label="بحث في الماشينز"></label>' +
      '<button type="button" class="btn btn-primary btn-block" data-action="add-machine" style="margin-bottom:12px">+ ماشين جديدة</button>' +
      (list.length ? list.map(machineCard).join('')
        : '<div class="card glass empty">مفيش ماشينز مطابقة هنا.</div>');
    var search = $('machineSearch');
    search.addEventListener('input', function () {
      ui.search = search.value;
      var pos = search.selectionStart;
      renderMachines();
      var again = $('machineSearch');
      again.focus();
      try { again.setSelectionRange(pos, pos); } catch (e) {}
    });
  }

  function renderMachine() {
    var m = machineById(ui.machineId);
    if (!m) { go('machines'); return; }
    var p = L.machineProgress(m);
    var assessed = L.assessServices(m.services);
    var servicesHtml = assessed.length ? assessed.map(function (s) {
      return '<div class="svc-row"><div class="svc-port">' + s.port + '/' + esc(s.protocol) + '</div>' +
        '<div style="flex:1;min-width:0"><strong>' + esc(s.service) + '</strong> ' + riskBadge(s.level) +
        (s.version ? '<div class="muted" dir="ltr" style="text-align:left">' + esc(s.version) + '</div>' : '') +
        '<div class="muted">' + esc(s.why) + '</div></div></div>';
    }).join('') : '<div class="empty">لسه مفيش خدمات. استورد نتيجة فحص من قسم الفحص أو عدّل الماشين وضيفها يدويًا.</div>';

    var stepQuery = (ui.stepSearch || '').trim().toLowerCase();
    var visibleSteps = stepQuery ? m.steps.filter(function (st) {
      return (st.title + ' ' + st.cmd + ' ' + st.playbook)
        .toLowerCase().indexOf(stepQuery) !== -1;
    }) : m.steps;
    var sectionCounts = {};
    m.steps.forEach(function (st) {
      sectionCounts[st.playbook] = sectionCounts[st.playbook] || { total: 0, done: 0 };
      sectionCounts[st.playbook].total++;
      if (st.done) sectionCounts[st.playbook].done++;
    });
    var lastPlaybook = null;
    var stepsHtml = visibleSteps.map(function (st) {
      var head = '';
      if (st.playbook !== lastPlaybook) {
        var counts = sectionCounts[st.playbook] || { total: 0, done: 0 };
        var collapsed = !stepQuery && ui.collapsedSections[st.playbook];
        head = '<button type="button" class="section-head" data-action="toggle-section" ' +
          'data-section="' + esc(st.playbook) + '">' +
          '<span>' + esc(st.playbook) + '</span>' +
          '<span class="badge">' + counts.done + '/' + counts.total + '</span>' +
          '<span class="section-arrow">' + (collapsed ? '▸' : '▾') + '</span></button>';
        lastPlaybook = st.playbook;
      }
      if (!stepQuery && ui.collapsedSections[st.playbook]) return head;
      return head + '<div class="step' + (st.done ? ' done' : '') + '">' +
        '<button type="button" class="task-check' + (st.done ? ' checked' : '') +
        '" data-action="toggle-step" data-step="' + st.id + '" aria-label="إكمال خطوة">' +
        (st.done ? '✓' : '') + '</button>' +
        '<div class="step-main"><div class="step-title">' + esc(st.title) + '</div>' +
        (st.cmd ? cmdHtml(st.cmd, m.ip) : '') +
        (st.expect ? '<div class="step-expect">النتيجة المتوقعة: ' + esc(st.expect) + '</div>' : '') +
        (st.note ? '<div class="step-expect">ملاحظتي: ' + esc(st.note) + '</div>' : '') +
        '<div class="task-actions">' +
          '<button type="button" class="icon-btn" data-action="step-note" data-step="' + st.id + '">ملاحظة</button>' +
          '<button type="button" class="icon-btn" data-action="delete-step" data-step="' + st.id + '">حذف الخطوة</button>' +
        '</div></div></div>';
    }).join('');

    $('view-machine').innerHTML =
      '<button type="button" class="btn btn-sm" data-action="nav" data-view="machines" style="margin-bottom:12px">→ كل الماشينز</button>' +
      '<div class="card glass"><h2>' + esc(m.name) + '</h2>' +
      '<div class="task-meta">' +
        '<span class="badge mono" dir="ltr">' + esc(m.ip || 'من غير IP') + '</span>' +
        (m.os ? '<span class="badge">' + esc(m.os) + '</span>' : '') +
        '<span class="badge status-' + m.status + '">' + esc(STATUSES[m.status]) + '</span>' +
        '<span class="badge">' + esc(m.difficulty) + '</span>' +
        '<span class="badge">مخاطر ' + L.riskScore(m.services) + '/100</span>' +
      '</div>' +
      (m.notes ? '<p class="muted" style="margin-top:10px">' + esc(m.notes) + '</p>' : '') +
      '<div class="progress"><div style="width:' + p.percent + '%"></div></div>' +
      '<p class="muted">خلصت ' + p.done + ' من ' + p.total + ' خطوة (' + p.percent + '%)</p>' +
      '<div class="task-actions">' +
        '<button type="button" class="btn btn-primary btn-sm" data-action="report" data-machine="' + m.id + '">طلّع التقرير</button>' +
        '<button type="button" class="btn btn-sm" data-action="regen-steps" data-machine="' + m.id + '">ولّد خطوات من الخدمات</button>' +
        '<button type="button" class="btn btn-sm" data-action="edit-machine" data-machine="' + m.id + '">تعديل</button>' +
      '</div></div>' +
      (m.services.length
        ? '<div class="card glass"><h3>الخدمات والمخاطر</h3>' + servicesHtml + '</div>' : '') +
      (m.id === 'linux' ? linuxGuideHtml() : '') +
      (m.id === 'ctf' ? ctfHtml() : '') +
      (m.id === 'ctf' ? '' :
      '<div class="card glass"><h3>' +
        (m.id === 'linux' ? 'أقسام الأوامر' :
          (m.id === 'defense' || m.id === 'famous') ? 'الأقسام' : 'خطوات الهجوم') + '</h3>' +
      '<label class="search-box" style="margin-bottom:6px"><span aria-hidden="true">⌕</span>' +
      '<input id="stepSearch" type="search" placeholder="ابحث في الأوامر والخطوات…" value="' +
      esc(ui.stepSearch || '') + '" aria-label="بحث في الخطوات"></label>' +
      (stepsHtml || '<div class="empty">لسه مفيش خطوات.</div>') +
      '<button type="button" class="btn btn-block" data-action="add-step" style="margin-top:12px">+ خطوة من عندي</button>' +
      '</div>');
    var stepSearch = $('stepSearch');
    if (stepSearch) {
      stepSearch.addEventListener('input', function () {
        ui.stepSearch = stepSearch.value;
        var pos = stepSearch.selectionStart;
        renderMachine();
        var again = $('stepSearch');
        if (again) {
          again.focus();
          try { again.setSelectionRange(pos, pos); } catch (e) { /* ignore */ }
        }
      });
    }
  }

  function ctfHtml() {
    var solved = state.settings.ctfSolved || [];
    var totalPoints = L.CTF_CHALLENGES.reduce(function (a, c) { return a + c.points; }, 0);
    var score = L.CTF_CHALLENGES.reduce(function (a, c) {
      return a + (solved.indexOf(c.id) !== -1 ? c.points : 0);
    }, 0);
    var percent = totalPoints ? Math.round((score / totalPoints) * 100) : 0;
    var cards = L.CTF_CHALLENGES.map(function (c) {
      var done = solved.indexOf(c.id) !== -1;
      var hintOpen = ui.ctfHints && ui.ctfHints[c.id];
      return '<div class="card glass" style="margin-top:12px">' +
        '<div class="task-meta"><span class="badge">' + esc(c.cat) + '</span>' +
        '<span class="badge risk-warm">' + c.points + ' نقطة</span>' +
        (done ? '<span class="badge status-rooted">اتحلت ✓</span>' : '') + '</div>' +
        '<h3 style="margin-top:10px">' + esc(c.title) + '</h3>' +
        '<p class="muted">' + esc(c.desc) + '</p>' +
        (hintOpen ? '<p class="muted">💡 ' + esc(c.hint) + '</p>' : '') +
        (done ? '' :
          '<div class="field"><input id="flag-' + c.id + '" dir="ltr" ' +
          'style="text-align:left" placeholder="flag{...}" aria-label="العلم"></div>' +
          '<div class="task-actions">' +
          '<button type="button" class="btn btn-primary btn-sm" data-action="submit-flag" ' +
          'data-challenge="' + c.id + '">سلّم العلم</button>' +
          '<button type="button" class="btn btn-sm" data-action="ctf-hint" ' +
          'data-challenge="' + c.id + '">' + (hintOpen ? 'اقفل التلميح' : 'تلميح') +
          '</button></div>') +
        '</div>';
    }).join('');
    return '<div class="card glass hero"><div class="hero-text">' +
      '<h3>🏁 نقاطك: ' + score + ' / ' + totalPoints + '</h3>' +
      '<p class="muted">حليت ' + solved.length + ' من ' + L.CTF_CHALLENGES.length +
      ' تحدية (' + percent + '%)</p>' +
      '<div class="progress"><div style="width:' + percent + '%"></div></div>' +
      '</div></div>' + cards;
  }

  function linuxGuideHtml() {
    var open = ui.guideOpen;
    var lessons = open ? L.LINUX_GUIDE.map(function (g, i) {
      return '<div class="guide-lesson"><h4>' + (i + 1) + '. ' + esc(g.title) +
        '</h4><p class="muted">' + esc(g.body) + '</p></div>';
    }).join('') : '';
    return '<div class="card glass hero"><div class="hero-text">' +
      '<h3>📘 دليل المبتدئين</h3>' +
      '<p class="muted">أول مرة تستخدم Linux؟ الدليل ده بيعرّفك على ' +
      'التيرمينال والأوامر من الصفر قبل ما تبدأ الأقسام.</p>' +
      '<button type="button" class="btn btn-primary" data-action="toggle-guide" ' +
      'style="margin-top:10px">' + (open ? 'اقفل الدليل' : 'افتح الدليل وابدأ') +
      '</button>' + lessons + '</div></div>';
  }

  /* ---------- scan import (NetScope) ---------- */
  /* ---------- laptop link (CyberLab Link on the same Wi-Fi) ---------- */
  var linkPending = {};
  var linkSeq = 0;
  window.__clHttp = function (id, status, body) {
    var cb = linkPending[id];
    if (cb) { delete linkPending[id]; cb(status, body); }
  };
  function linkBase() {
    var host = (state.settings.link.host || '').trim()
      .replace(/^https?:\/\//i, '').replace(/\/$/, '');
    if (!host) return '';
    if (!/:\d+$/.test(host)) host += ':8765';
    return 'http://' + host;
  }
  function linkRequest(path, method, payload, cb) {
    var base = linkBase();
    if (!base) { cb(0, 'no-host'); return; }
    var url = base + path;
    var body = payload ? JSON.stringify(payload) : '';
    var b = window.AndroidBridge || null;
    if (b && b.httpRequest) {
      var id = 'l' + (++linkSeq);
      linkPending[id] = cb;
      b.httpRequest(id, url, method, state.settings.link.token || '', body);
      return;
    }
    if (window.fetch) {  // browser fallback
      fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json',
                   'X-CyberLab-Token': state.settings.link.token || '' },
        body: body || undefined
      }).then(function (r) {
        return r.text().then(function (t) { cb(r.status, t); });
      }).catch(function () { cb(0, 'unreachable'); });
      return;
    }
    cb(0, 'unreachable');
  }
  function linkError(status, body) {
    if (status === 0) {
      return 'مش قادر أوصل للاب. اتأكد إن الفون واللاب على نفس الواي فاي، ' +
        'وإن أداة CyberLab Link شغالة على اللاب، والعنوان صح.';
    }
    if (status === 401) return 'كود الربط غلط، انسخه من شاشة اللاب زي ما هو.';
    var err = '';
    try { err = JSON.parse(body).error || ''; } catch (e) { /* not json */ }
    if (err === 'nmap-not-installed') return 'Nmap مش متثبت على اللاب، ثبّته الأول.';
    if (err === 'bad-target') return 'الهدف مش صالح، اكتب IP أو شبكة زي 192.168.56.0/24.';
    if (err === 'scan-timeout') return 'الفحص طول قوي ووقف، جرّب البروفايل السريع.';
    if (err === 'no-scan-yet') return 'لسه مفيش فحص على اللاب، اعمل فحص الأول.';
    return 'اللاب رد بخطأ (' + status + ')' + (err ? ': ' + err : '');
  }
  function readLinkInputs() {
    if ($('linkHost')) state.settings.link.host = $('linkHost').value.trim();
    if ($('linkToken')) state.settings.link.token = $('linkToken').value.trim();
    if ($('linkTarget')) state.settings.link.target = $('linkTarget').value.trim();
    if ($('linkProfile')) state.settings.link.profile = $('linkProfile').value;
    save();
  }
  function linkCardHtml() {
    var link = state.settings.link;
    var busy = ui.linkBusy;
    return '<div class="card glass"><h3>🔗 ربط اللاب (مباشرة على الواي فاي)</h3>' +
      '<p class="muted" style="line-height:1.7">شغّل أداة <span class="mono" dir="ltr">cyberlab_link.py</span> على اللاب ' +
      '(نفس الواي فاي بتاع الفون)، وحط عنوان اللاب وكود الربط اللي هيظهروا عندك، ' +
      'وبعدين افحص من هنا على طول والنتيجة هتتحلّل لوحدها.</p>' +
      '<div class="field"><label for="linkHost">عنوان اللاب</label>' +
      '<input id="linkHost" dir="ltr" style="text-align:left" placeholder="192.168.1.20:8765" value="' +
        esc(link.host) + '"></div>' +
      '<div class="field"><label for="linkToken">كود الربط</label>' +
      '<input id="linkToken" dir="ltr" style="text-align:left" placeholder="a1b2c3d4" value="' +
        esc(link.token) + '"></div>' +
      '<div class="field"><label for="linkTarget">الهدف (IP أو شبكة اللاب بتاعتك)</label>' +
      '<input id="linkTarget" dir="ltr" style="text-align:left" placeholder="192.168.56.101" value="' +
        esc(link.target) + '"></div>' +
      '<div class="field"><label for="linkProfile">نوع الفحص</label>' +
      '<select id="linkProfile">' +
        '<option value="quick"' + (link.profile === 'quick' ? ' selected' : '') + '>سريع — أهم 100 بورت + الخدمات</option>' +
        '<option value="full"' + (link.profile === 'full' ? ' selected' : '') + '>كامل — خدمات + نظام التشغيل</option>' +
        '<option value="ping"' + (link.profile === 'ping' ? ' selected' : '') + '>اكتشاف أجهزة بس</option>' +
      '</select></div>' +
      '<div class="stack">' +
        '<button type="button" class="btn btn-primary btn-block" data-action="link-scan"' +
          (busy ? ' disabled' : '') + '>' +
          (busy ? '⏳ اللاب بيفحص دلوقت…' : 'افحص من اللاب دلوقت') + '</button>' +
        '<button type="button" class="btn btn-block" data-action="link-test"' +
          (busy ? ' disabled' : '') + '>اختبر الاتصال باللاب</button>' +
        '<button type="button" class="btn btn-block" data-action="link-last"' +
          (busy ? ' disabled' : '') + '>هات آخر فحص من اللاب</button>' +
      '</div>' +
      '<p class="muted" style="margin-top:12px">الربط على الشبكة المحلية بس وبكود، ' +
      'وافحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.</p></div>';
  }

  function renderScan() {
    var hostsHtml = '';
    if (ui.scanHosts) {
      hostsHtml = ui.scanHosts.map(function (host, idx) {
        var assessed = L.assessServices(host.services);
        return '<div class="card glass"><h3><span class="mono" dir="ltr">' + esc(host.ip) + '</span>' +
          (host.hostname ? ' · ' + esc(host.hostname) : '') + '</h3>' +
          '<p class="muted">' + (host.os ? esc(host.os) + ' · ' : '') +
          host.services.length + ' خدمة مفتوحة · مخاطر ' + L.riskScore(host.services) + '/100</p>' +
          assessed.map(function (s) {
            return '<div class="svc-row"><div class="svc-port">' + s.port + '/' + esc(s.protocol) + '</div>' +
              '<div style="flex:1;min-width:0"><strong>' + esc(s.service) + '</strong> ' + riskBadge(s.level) +
              (s.version ? '<div class="muted" dir="ltr" style="text-align:left">' + esc(s.version) + '</div>' : '') +
              '<div class="muted">' + esc(s.why) + '</div></div></div>';
          }).join('') +
          '<button type="button" class="btn btn-primary btn-block" data-action="host-to-machine" data-host="' +
          idx + '" style="margin-top:12px">حوّله لماشين في اللاب بخطوات هجوم جاهزة</button></div>';
      }).join('');
    }
    $('view-scan').innerHTML = linkCardHtml() +
      '<div class="card glass"><h3>فحص الشبكة يدوي (NetScope)</h3>' +
      '<p class="muted" style="line-height:1.7">على اللاب شغّل Nmap على شبكتك أو ماشين اللاب بتاعتك وطلّع النتيجة XML، ' +
      'وبعدين الصقها أو ارفعها هنا. البرنامج هيحلّل الخدمات والمخاطر ويحوّل كل جهاز لماشين بخطوات جاهزة.</p>' +
      cmdHtml('nmap -sV -O -oX scan.xml 192.168.56.0/24', '') +
      '<div class="field" style="margin-top:14px"><label for="scanXml">نتيجة الفحص XML</label>' +
      '<textarea id="scanXml" class="code-input" placeholder="الصق محتوى scan.xml هنا…"></textarea></div>' +
      '<div class="stack">' +
        '<button type="button" class="btn btn-primary btn-block" data-action="analyze-scan">حلّل النتيجة</button>' +
        '<button type="button" class="btn btn-block" data-action="upload-scan">ارفع ملف scan.xml</button>' +
        '<button type="button" class="btn btn-block" data-action="sample-scan">جرّب بنتيجة جاهزة (Metasploitable)</button>' +
      '</div>' +
      '<p class="muted" style="margin-top:12px">افحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.</p></div>' +
      hostsHtml;
  }
  var SAMPLE_XML = '<?xml version="1.0"?>\n<nmaprun scanner="nmap">\n' +
    '<host><status state="up"/><address addr="192.168.56.101" addrtype="ipv4"/>' +
    '<hostnames><hostname name="metasploitable" type="PTR"/></hostnames><ports>' +
    '<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port>' +
    '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="4.7p1 Debian"/></port>' +
    '<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Linux telnetd"/></port>' +
    '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.2.8"/></port>' +
    '<port protocol="tcp" portid="139"><state state="open"/><service name="netbios-ssn" product="Samba smbd" version="3.0.20"/></port>' +
    '<port protocol="tcp" portid="445"><state state="open"/><service name="netbios-ssn" product="Samba smbd" version="3.0.20"/></port>' +
    '<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="5.0.51a"/></port>' +
    '<port protocol="tcp" portid="5900"><state state="open"/><service name="vnc" product="VNC" version="protocol 3.3"/></port>' +
    '</ports><os><osmatch name="Linux 2.6.X"/></os></host>\n</nmaprun>';
  function analyzeScan(xml) {
    var parsed = L.parseNmapXml(xml);
    if (!parsed.ok) {
      toast(parsed.error === 'no-hosts'
        ? 'النتيجة مفيهاش أجهزة شغالة، اتأكد من الفحص'
        : 'ده مش ملف Nmap XML صالح، طلّعه بـ -oX');
      return;
    }
    ui.scanHosts = parsed.hosts;
    renderScan();
    toast('اتحللت النتيجة: ' + parsed.hosts.length + ' جهاز');
  }

  /* ---------- commands library ---------- */
  function renderCommands() {
    var list = L.searchCommands(ui.cmdSearch);
    var machineOptions = '<option value="">من غير ماشين (TARGET_IP)</option>' +
      state.machines.map(function (m) {
        return '<option value="' + m.id + '"' + (ui.cmdMachine === m.id ? ' selected' : '') + '>' +
          esc(m.name) + ' · ' + esc(m.ip) + '</option>';
      }).join('');
    var selected = machineById(ui.cmdMachine);
    var ip = selected ? selected.ip : '';
    var lastCat = null;
    var html = list.map(function (c) {
      var head = '';
      if (c.cat !== lastCat) { head = '<h3 style="margin:18px 0 10px">' + esc(c.cat) + '</h3>'; lastCat = c.cat; }
      return head + '<div class="card glass" style="margin-bottom:10px">' +
        '<strong>' + esc(c.title) + '</strong>' + cmdHtml(c.cmd, ip) +
        (c.note ? '<p class="muted" style="margin-top:8px">' + esc(c.note) + '</p>' : '') + '</div>';
    }).join('');
    $('view-commands').innerHTML =
      '<label class="search-box"><span aria-hidden="true">⌕</span>' +
      '<input id="cmdSearch" type="search" placeholder="ابحث عن أمر أو أداة…" value="' +
      esc(ui.cmdSearch) + '" aria-label="بحث في الأوامر"></label>' +
      '<div class="field"><label for="cmdMachine">حط IP ماشين في الأوامر</label>' +
      '<select id="cmdMachine">' + machineOptions + '</select></div>' +
      (html || '<div class="card glass empty">مفيش أوامر مطابقة.</div>');
    var search = $('cmdSearch');
    search.addEventListener('input', function () {
      ui.cmdSearch = search.value;
      var pos = search.selectionStart;
      renderCommands();
      var again = $('cmdSearch');
      again.focus();
      try { again.setSelectionRange(pos, pos); } catch (e) {}
    });
    $('cmdMachine').addEventListener('change', function (e) {
      ui.cmdMachine = e.target.value;
      renderCommands();
    });
  }

  /* ---------- vault ---------- */
  function lockVault(silent) {
    vaultSession.password = null;
    vaultSession.notes = null;
    clearTimeout(vaultSession.timer);
    if (ui.view === 'vault') renderVault();
    if (!silent) toast('الخزنة اتقفلت');
  }
  function armVaultTimer() {
    clearTimeout(vaultSession.timer);
    vaultSession.timer = setTimeout(function () { lockVault(); }, 3 * 60 * 1000);
  }
  document.addEventListener('visibilitychange', function () {
    if (document.hidden && vaultSession.password) lockVault(true);
  });

  function renderVault() {
    var box = $('view-vault');
    if (!state.vault.verifier) {
      box.innerHTML =
        '<div class="card glass lock-wrap"><div class="lock-icon">🔐</div>' +
        '<h2>اعمل خزنتك المشفرة</h2>' +
        '<p class="muted" style="line-height:1.7">ملاحظاتك وتقاريرك هتتشفر بـAES-256 وكلمة مرورك بس هي اللي تفتحها. ' +
        'كلمة المرور مش بتتخزن في أي حتة، فلو نسيتها البيانات مش هترجع.</p>' +
        '<div class="field" style="text-align:right"><label for="vaultNewPass">كلمة مرور الخزنة</label>' +
        '<input id="vaultNewPass" type="password" autocomplete="new-password" placeholder="8 حروف على الأقل"></div>' +
        '<div class="field" style="text-align:right"><label for="vaultNewPass2">كررها</label>' +
        '<input id="vaultNewPass2" type="password" autocomplete="new-password"></div>' +
        '<button type="button" class="btn btn-primary btn-block" data-action="vault-create">اعمل الخزنة</button></div>';
      return;
    }
    if (!vaultSession.password) {
      box.innerHTML =
        '<div class="card glass lock-wrap"><div class="lock-icon">🔒</div>' +
        '<h2>الخزنة مقفولة</h2>' +
        '<p class="muted">فيها ' + (state.vault.count || 0) + ' ملاحظة مشفرة.</p>' +
        '<div class="field" style="text-align:right;margin-top:16px"><label for="vaultPass">كلمة المرور</label>' +
        '<input id="vaultPass" type="password" autocomplete="current-password"></div>' +
        '<button type="button" class="btn btn-primary btn-block" data-action="vault-unlock">افتح الخزنة</button>' +
        '<button type="button" class="btn btn-block" data-action="vault-export" style="margin-top:10px">صدّر نسخة مشفرة احتياطية</button></div>';
      return;
    }
    var notes = vaultSession.notes || [];
    box.innerHTML =
      '<div class="card glass"><h3>🔓 الخزنة مفتوحة</h3>' +
      '<p class="muted">هتتقفل لوحدها بعد 3 دقايق أو لو خرجت من التطبيق.</p>' +
      '<div class="task-actions">' +
        '<button type="button" class="btn btn-primary btn-sm" data-action="vault-add-note">+ ملاحظة سرية</button>' +
        '<button type="button" class="btn btn-sm" data-action="vault-export">نسخة مشفرة</button>' +
        '<button type="button" class="btn btn-sm" data-action="vault-lock">اقفل دلوقت</button>' +
      '</div></div>' +
      (notes.length ? notes.map(function (n) {
        return '<article class="task"><div class="task-main">' +
          '<div class="task-title">' + esc(n.title) + '</div>' +
          '<div class="task-notes">' + esc(n.body) + '</div>' +
          '<div class="task-meta"><span class="badge">' + esc(n.date || '') + '</span></div>' +
          '<div class="task-actions">' +
            '<button type="button" class="icon-btn" data-action="vault-copy-note" data-note="' + n.id + '">نسخ</button>' +
            '<button type="button" class="icon-btn" data-action="vault-delete-note" data-note="' + n.id + '">حذف</button>' +
          '</div></div></article>';
      }).join('') : '<div class="card glass empty">الخزنة فاضية. ضيف أول ملاحظة سرية، أو احفظ تقرير ماشين جواها.</div>');
  }

  function persistVaultNotes() {
    if (!vaultSession.password) return Promise.resolve();
    var plain = JSON.stringify(vaultSession.notes || []);
    return vaultEncrypt(vaultSession.password, plain).then(function (box) {
      state.vault.notes = [{ id: 'vault-data', data: box }];
      state.vault.count = (vaultSession.notes || []).length;
      save();
    });
  }
  function openVaultWith(password) {
    return vaultDecrypt(password, state.vault.verifier).then(function (text) {
      if (text !== VERIFIER_TEXT) throw new Error('bad-password');
      var stored = state.vault.notes.find(function (n) { return n.id === 'vault-data'; });
      if (!stored) return [];
      return vaultDecrypt(password, stored.data).then(function (plain) {
        return JSON.parse(plain);
      });
    }).then(function (notes) {
      vaultSession.password = password;
      vaultSession.notes = Array.isArray(notes) ? notes : [];
      armVaultTimer();
      renderVault();
      toast('الخزنة اتفتحت');
    });
  }

  /* ---------- settings ---------- */
  function renderSettings() {
    var p = state.profile;
    var initial = (p.name || '؟').trim().charAt(0) || '؟';
    var webVersion = (window.AndroidBridge && window.AndroidBridge.getWebVersion)
      ? window.AndroidBridge.getWebVersion() : '1.5.0';
    $('view-settings').innerHTML =
      '<div class="card glass hero"><div class="hero-text">' +
        '<h3>🧑‍💻 رفاعي</h3>' +
        '<p class="muted">البرنامج ده اتعمل وبيتطوّر مع رفاعي. كلّمه في الشات ' +
        'وقولّه يضيف أو يعدّل، والتحديث هيوصلك هنا لوحده من غير ما ' +
        'تثبّت حاجة من جديد.</p>' +
        '<p class="muted">نسخة الواجهة الحالية: <span class="mono" dir="ltr">' +
          esc(webVersion) + '</span></p>' +
        '<button type="button" class="btn btn-primary" data-action="check-updates" ' +
          'style="margin-top:10px">شيّك على تحديثات رفاعي</button>' +
      '</div></div>' +
      '<div class="card glass"><h3>🌐 اللغة</h3>' +
        '<p class="muted">اختار لغة الواجهة. محتوى الماشينز التعليمي بالعربي.</p>' +
        '<div class="task-actions">' +
        '<button type="button" class="btn' + (currentLang() === 'ar' ? ' btn-primary' : '') +
          '" data-action="set-lang" data-lang="ar">العربية</button>' +
        '<button type="button" class="btn' + (currentLang() === 'en' ? ' btn-primary' : '') +
          '" data-action="set-lang" data-lang="en">English</button>' +
        '</div></div>' +
      '<div class="card glass"><div class="profile-head"><div class="avatar">' + esc(initial) + '</div>' +
        '<div><strong>' + esc(p.name || 'من غير اسم') + '</strong>' +
        (p.title ? '<div class="muted">' + esc(p.title) + '</div>' : '') +
        (p.bio ? '<div class="muted">' + esc(p.bio) + '</div>' : '') + '</div></div>' +
        '<div class="field"><label for="profileName">الاسم (بيظهر في التقارير)</label><input id="profileName" type="text" value="' + esc(p.name) + '"></div>' +
        '<div class="field"><label for="profileTitle">الـTitle</label><input id="profileTitle" type="text" value="' + esc(p.title) + '"></div>' +
        '<div class="field"><label for="profileBio">الـBio</label><textarea id="profileBio">' + esc(p.bio) + '</textarea></div>' +
        '<button type="button" class="btn btn-primary btn-block" data-action="save-profile">احفظ البروفايل</button></div>' +
      '<div class="card glass"><h3>الألوان والجرافيك</h3>' +
        '<p class="muted" style="margin-bottom:12px">اختار ثيم الألوان، والجرافيك يدوي Low / Balanced / High بس — مفيش Auto. نفس المشهد في كل مستوى، وعلى Low أهدى وأخف عشان الفون ما يسخنش.</p>' +
        '<div class="theme-picker">' + THEMES.map(function (t) {
          return '<button type="button" class="theme-swatch swatch-' + t.id +
            (state.settings.theme === t.id ? ' active' : '') +
            '" data-action="theme" data-theme="' + t.id + '">' + t.label + '</button>';
        }).join('') + '</div>' +
        '<div class="radio-row" style="margin-top:14px">' +
          [{ id: 'low', label: 'Low', sub: 'أخف وأهدى' },
           { id: 'balanced', label: 'Balanced', sub: 'متوازن' },
           { id: 'high', label: 'High', sub: 'حركة كاملة' }].map(function (g) {
            return '<button type="button" class="radio-card' +
              (state.settings.graphics === g.id ? ' active' : '') +
              '" data-action="graphics" data-graphics="' + g.id + '">' + g.label +
              '<br><span class="muted">' + g.sub + '</span></button>';
          }).join('') +
        '</div></div>' +
      '<div class="card glass"><h3>بياناتك على الفون ده</h3>' +
        '<p class="muted" style="margin-bottom:12px">الماشينز وخطواتك محفوظة محليًا، وملاحظات الخزنة مشفرة. صدّر نسخة JSON قبل ما تغيّر فون.</p>' +
        '<div class="stack">' +
          '<button type="button" class="btn btn-block" data-action="export">تصدير نسخة احتياطية JSON</button>' +
          '<button type="button" class="btn btn-block" data-action="import">استيراد نسخة JSON</button>' +
          '<button type="button" class="btn btn-danger btn-block" data-action="reset">Reset كل البيانات</button>' +
        '</div></div>' +
      '<div class="card glass"><h3>عن CyberLab</h3>' +
        '<p class="muted" style="line-height:1.7">لاب + فحص شبكة + خزنة مشفرة في برنامج واحد، بيشتغل أوفلاين. ' +
        'الفحص هنا بيحلّل نتيجة Nmap اللي تطلعها من اللاب، والفحص المباشر من اللاب هييجي في مرحلة جاية. ' +
        'استخدمه بس على أجهزة وشبكات بتاعتك أو مصرح لك تختبرها.</p>' +
        '<p class="muted" style="margin-top:10px">CyberLab Phone v1.4</p></div>';
  }

  function renderView() {
    applyLanguage();
    ({ dashboard: renderDashboard, machines: renderMachines, machine: renderMachine,
       scan: renderScan, commands: renderCommands, vault: renderVault,
       settings: renderSettings })[ui.view]();
    renderNav();
    translateDom(document.body);
  }

  /* ---------- modals ---------- */
  function openModal(html) {
    $('modalBox').innerHTML = html;
    translateDom($('modalBox'));
    $('modalBackdrop').classList.remove('hidden');
  }
  function closeModal() {
    $('modalBackdrop').classList.add('hidden');
    $('modalBox').innerHTML = '';
  }
  $('modalBackdrop').addEventListener('click', function (e) {
    if (e.target === $('modalBackdrop')) closeModal();
  });

  function serviceRowHtml(svc) {
    svc = svc || { port: '', service: '', version: '' };
    return '<div class="editor-row svc-edit-row"><div class="row-fields">' +
      '<div class="form-row">' +
      '<input type="number" class="svc-port-in" placeholder="البورت" value="' + esc(svc.port) + '">' +
      '<input type="text" class="svc-name-in" placeholder="الخدمة، مثال ftp" value="' + esc(svc.service) + '">' +
      '</div>' +
      '<input type="text" class="svc-version-in" placeholder="الإصدار، مثال vsftpd 2.3.4" value="' + esc(svc.version) + '">' +
      '</div>' +
      '<button type="button" class="icon-btn" data-action="remove-row" aria-label="شيل الخدمة">✕</button></div>';
  }
  function openMachineModal(machine) {
    var isNew = !machine;
    machine = machine || { name: '', ip: '', os: '', difficulty: 'متوسطة', status: 'todo',
      notes: '', services: [] };
    openModal(
      '<h2>' + (isNew ? 'ماشين جديدة' : 'تعديل الماشين') + '</h2>' +
      '<div class="field"><label for="mName">اسم الماشين *</label>' +
      '<input id="mName" type="text" value="' + esc(machine.name) + '" placeholder="مثال: Metasploitable 2"></div>' +
      '<div class="form-row">' +
        '<div class="field"><label for="mIp">الـIP</label><input id="mIp" type="text" dir="ltr" value="' + esc(machine.ip) + '" placeholder="192.168.56.101"></div>' +
        '<div class="field"><label for="mOs">نظام التشغيل</label><input id="mOs" type="text" value="' + esc(machine.os) + '" placeholder="Linux"></div>' +
      '</div>' +
      '<div class="form-row">' +
        '<div class="field"><label for="mDiff">الصعوبة</label><select id="mDiff">' +
          DIFFS.map(function (d) {
            return '<option value="' + d + '"' + (machine.difficulty === d ? ' selected' : '') + '>' + d + '</option>';
          }).join('') + '</select></div>' +
        '<div class="field"><label for="mStatus">الحالة</label><select id="mStatus">' +
          Object.keys(STATUSES).map(function (k) {
            return '<option value="' + k + '"' + (machine.status === k ? ' selected' : '') + '>' + STATUSES[k] + '</option>';
          }).join('') + '</select></div>' +
      '</div>' +
      '<div class="field"><label>الخدمات المفتوحة</label>' +
        '<div id="svcRows">' + machine.services.map(serviceRowHtml).join('') + '</div>' +
        '<button type="button" class="btn btn-sm" data-action="add-svc-row">+ خدمة</button>' +
        '<p class="muted" style="margin-top:8px">أو استورد نتيجة Nmap من قسم الفحص وهي هتملى الخدمات لوحدها.</p></div>' +
      '<div class="field"><label for="mNotes">ملاحظات</label>' +
      '<textarea id="mNotes">' + esc(machine.notes) + '</textarea></div>' +
      '<p class="field-error hidden" id="machineFormError"></p>' +
      '<div class="modal-actions">' +
        '<button type="button" class="btn btn-primary" data-action="save-machine" data-machine="' + (machine.id || '') + '">احفظ</button>' +
        '<button type="button" class="btn" data-action="close-modal">إلغاء</button>' +
      '</div>');
    setTimeout(function () { var el = $('mName'); if (el) el.focus(); }, 60);
  }
  function saveMachineFromModal(existingId) {
    var name = $('mName').value.trim();
    if (!name) {
      var err = $('machineFormError');
      err.textContent = 'اكتب اسم الماشين الأول.';
      err.classList.remove('hidden');
      return;
    }
    var services = Array.prototype.map.call(document.querySelectorAll('.svc-edit-row'), function (row) {
      return { port: Number(row.querySelector('.svc-port-in').value) || 0, protocol: 'tcp',
        service: row.querySelector('.svc-name-in').value.trim(),
        version: row.querySelector('.svc-version-in').value.trim() };
    }).filter(function (s) { return s.port > 0 && s.service; });
    var data = { name: name, ip: $('mIp').value.trim(), os: $('mOs').value.trim(),
      difficulty: $('mDiff').value, status: $('mStatus').value,
      notes: $('mNotes').value.trim(), services: services };
    var old = existingId ? machineById(existingId) : null;
    if (old) {
      Object.assign(old, data);
      toast('اتحفظت الماشين');
    } else {
      var machine = Object.assign({ id: uid(), createdAt: Date.now(),
        steps: stepsFromPlaybooks(services) }, data);
      state.machines.push(machine);
      ui.machineId = machine.id;
      toast('اتضافت الماشين بخطوات هجوم جاهزة');
    }
    save(); closeModal();
    if (!old) go('machine'); else renderView();
  }

  function openReportModal(machine) {
    var report = L.buildReport(machine, state.profile.name, today());
    openModal(
      '<h2>تقرير: ' + esc(machine.name) + '</h2>' +
      '<div class="report-box" id="reportBox">' + esc(report) + '</div>' +
      '<div class="stack" style="margin-top:14px">' +
        '<button type="button" class="btn btn-primary btn-block" data-action="report-download" data-machine="' + machine.id + '">نزّل التقرير Markdown</button>' +
        '<button type="button" class="btn btn-block" data-action="report-copy" data-machine="' + machine.id + '">انسخ التقرير</button>' +
        '<button type="button" class="btn btn-block" data-action="report-to-vault" data-machine="' + machine.id + '">احفظه في الخزنة المشفرة</button>' +
        '<button type="button" class="btn btn-block" data-action="close-modal">إغلاق</button>' +
      '</div>');
  }

  /* ---------- export / import / reset ---------- */
  function exportData() {
    downloadText('cyberlab-backup-' + today() + '.json',
      JSON.stringify(state, null, 2), 'application/json');
    toast('نزّلت نسخة احتياطية (الخزنة جواها مشفرة)');
  }
  var importMode = 'backup';
  $('importFile').addEventListener('change', function (e) {
    var file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || '');
      if (importMode === 'scan') { analyzeScan(text); return; }
      try {
        var data = JSON.parse(text);
        if (!data || !Array.isArray(data.machines)) {
          toast('الملف ده مش نسخة CyberLab صالحة');
          return;
        }
        if (!confirm('الاستيراد هيبدّل بياناتك الحالية باللي في الملف. أكمل؟')) return;
        downloadText('cyberlab-before-import-' + today() + '.json',
          JSON.stringify(state, null, 2), 'application/json');
        state = normalizeState(data);
        lockVault(true);
        save(); applyScene(); go('dashboard');
        toast('تم الاستيراد');
      } catch (err) { toast('مش قادر أقرا الملف ده'); }
    };
    reader.readAsText(file);
  });

  /* ---------- global actions ---------- */
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-action]');
    if (!btn) return;
    var action = btn.dataset.action;
    var machine = btn.dataset.machine ? machineById(btn.dataset.machine) : null;
    var current = machineById(ui.machineId);

    switch (action) {
      case 'nav': go(btn.dataset.view); break;
      case 'copy-cmd': copyText(btn.dataset.cmd); break;
      case 'add-machine': openMachineModal(null); break;
      case 'edit-machine': if (machine) openMachineModal(machine); break;
      case 'save-machine': saveMachineFromModal(btn.dataset.machine || null); break;
      case 'close-modal': closeModal(); break;
      case 'add-svc-row': $('svcRows').insertAdjacentHTML('beforeend', serviceRowHtml()); break;
      case 'remove-row': btn.closest('.editor-row').remove(); break;
      case 'open-machine': ui.machineId = btn.dataset.machine; ui.stepSearch = ''; go('machine'); break;
      case 'delete-machine': {
        if (!machine) break;
        var idx = state.machines.indexOf(machine);
        var removed = machine;
        state.machines = state.machines.filter(function (m) { return m.id !== machine.id; });
        save(); renderView();
        toastAction('اتحذفت ماشين «' + removed.name + '»', 'تراجع', function () {
          state.machines.splice(Math.min(idx, state.machines.length), 0, removed);
          save(); renderView(); toast('رجعت الماشين');
        });
        break;
      }
      case 'toggle-section': {
        var sec = btn.dataset.section;
        ui.collapsedSections[sec] = !ui.collapsedSections[sec];
        renderMachine();
        break;
      }
      case 'ctf-hint': {
        var cid = btn.dataset.challenge;
        ui.ctfHints[cid] = !ui.ctfHints[cid];
        renderMachine();
        break;
      }
      case 'submit-flag': {
        var chId = btn.dataset.challenge;
        var challenge = L.CTF_CHALLENGES.filter(function (c) {
          return c.id === chId;
        })[0];
        var input = $('flag-' + chId);
        if (challenge && input && L.hashFlag(input.value) === challenge.flagHash) {
          if (state.settings.ctfSolved.indexOf(chId) === -1) {
            state.settings.ctfSolved.push(chId);
            save();
          }
          toast('صح يا بطل 🎉 +' + challenge.points + ' نقطة');
          renderMachine();
        } else {
          toast('العلم ده مش صح، جرّب تاني أو افتح التلميح');
        }
        break;
      }
      case 'toggle-guide':
        ui.guideOpen = !ui.guideOpen;
        renderMachine();
        break;
      case 'toggle-step': {
        if (!current) break;
        var step = current.steps.find(function (s) { return s.id === btn.dataset.step; });
        if (!step) break;
        step.done = !step.done;
        var prog = L.machineProgress(current);
        if (prog.total && prog.done === prog.total) current.status = 'rooted';
        else if (prog.done > 0 && current.status === 'todo') current.status = 'doing';
        save(); renderMachine();
        break;
      }
      case 'delete-step':
        if (current) {
          current.steps = current.steps.filter(function (s) { return s.id !== btn.dataset.step; });
          save(); renderMachine();
        }
        break;
      case 'step-note': {
        if (!current) break;
        var st = current.steps.find(function (s) { return s.id === btn.dataset.step; });
        if (!st) break;
        openModal('<h2>ملاحظة على الخطوة</h2>' +
          '<p class="muted">' + esc(st.title) + '</p>' +
          '<div class="field"><label for="stepNote">ملاحظتك</label>' +
          '<textarea id="stepNote" placeholder="إيه اللي حصل؟ لقيت إيه؟">' + esc(st.note) + '</textarea></div>' +
          '<div class="modal-actions">' +
          '<button type="button" class="btn btn-primary" data-action="save-step-note" data-step="' + st.id + '">احفظ</button>' +
          '<button type="button" class="btn" data-action="close-modal">إلغاء</button></div>');
        break;
      }
      case 'save-step-note': {
        if (!current) break;
        var st2 = current.steps.find(function (s) { return s.id === btn.dataset.step; });
        if (st2) { st2.note = $('stepNote').value.trim(); save(); }
        closeModal(); renderMachine();
        break;
      }
      case 'add-step':
        openModal('<h2>خطوة من عندي</h2>' +
          '<div class="field"><label for="newStepTitle">اسم الخطوة *</label><input id="newStepTitle" type="text"></div>' +
          '<div class="field"><label for="newStepCmd">الأمر (استخدم {IP} مكان عنوان الماشين)</label>' +
          '<input id="newStepCmd" type="text" dir="ltr" placeholder="nmap -sV {IP}"></div>' +
          '<div class="field"><label for="newStepExpect">النتيجة المتوقعة</label><input id="newStepExpect" type="text"></div>' +
          '<div class="modal-actions">' +
          '<button type="button" class="btn btn-primary" data-action="save-step">ضيف الخطوة</button>' +
          '<button type="button" class="btn" data-action="close-modal">إلغاء</button></div>');
        break;
      case 'save-step': {
        if (!current) break;
        var title = $('newStepTitle').value.trim();
        if (!title) { toast('اكتب اسم الخطوة'); break; }
        current.steps.push({ id: uid(), playbook: 'خطواتي', title: title,
          cmd: $('newStepCmd').value.trim(), expect: $('newStepExpect').value.trim(),
          done: false, note: '' });
        save(); closeModal(); renderMachine();
        break;
      }
      case 'regen-steps':
        if (machine && confirm('أولّد خطوات الهجوم من الخدمات الحالية؟ الخطوات الحالية وتقدمك فيها هيتبدلوا.')) {
          machine.steps = stepsFromPlaybooks(machine.services);
          save(); renderView(); toast('اتولدت خطوات جديدة من الخدمات');
        }
        break;
      case 'report': if (machine) openReportModal(machine); break;
      case 'report-download':
        if (machine) {
          downloadText('cyberlab-' + machine.name.replace(/[^\w-]+/g, '_') + '-report.md',
            L.buildReport(machine, state.profile.name, today()), 'text/markdown;charset=utf-8');
          toast('نزّل التقرير');
        }
        break;
      case 'report-copy':
        if (machine) copyText(L.buildReport(machine, state.profile.name, today()), 'اتنسخ التقرير');
        break;
      case 'report-to-vault': {
        if (!machine) break;
        if (!state.vault.verifier) { closeModal(); go('vault'); toast('اعمل الخزنة الأول'); break; }
        if (!vaultSession.password) { closeModal(); go('vault'); toast('افتح الخزنة الأول وبعدين احفظ التقرير'); break; }
        vaultSession.notes.unshift({ id: uid(), title: 'تقرير: ' + machine.name,
          body: L.buildReport(machine, state.profile.name, today()), date: today() });
        persistVaultNotes().then(function () {
          closeModal(); toast('اتحفظ التقرير في الخزنة المشفرة');
        }).catch(function () { toast('الحفظ في الخزنة فشل'); });
        break;
      }
      case 'analyze-scan': analyzeScan($('scanXml').value); break;
      case 'link-test':
        readLinkInputs();
        ui.linkBusy = true; renderScan();
        linkRequest('/ping', 'GET', null, function (status, body) {
          ui.linkBusy = false; renderScan();
          if (status === 200) {
            var info = {};
            try { info = JSON.parse(body); } catch (e) { /* ignore */ }
            toast(info.nmap
              ? 'متصل باللاب ✅ و Nmap جاهز للفحص'
              : 'متصل باللاب ✅ بس Nmap مش متثبت عليه');
          } else {
            toast(linkError(status, body));
          }
        });
        break;
      case 'link-scan':
        readLinkInputs();
        if (!state.settings.link.target) { toast('اكتب الهدف الأول'); break; }
        ui.linkBusy = true; renderScan();
        toast('بعت طلب الفحص للاب، استنى شوية…');
        linkRequest('/scan', 'POST', {
          target: state.settings.link.target,
          profile: state.settings.link.profile
        }, function (status, body) {
          ui.linkBusy = false;
          if (status === 200) { analyzeScan(body); }
          else { renderScan(); toast(linkError(status, body)); }
        });
        break;
      case 'link-last':
        readLinkInputs();
        ui.linkBusy = true; renderScan();
        linkRequest('/last', 'GET', null, function (status, body) {
          ui.linkBusy = false;
          if (status === 200) { analyzeScan(body); }
          else { renderScan(); toast(linkError(status, body)); }
        });
        break;
      case 'sample-scan': $('scanXml').value = SAMPLE_XML; analyzeScan(SAMPLE_XML); break;
      case 'upload-scan': importMode = 'scan'; $('importFile').click(); break;
      case 'host-to-machine': {
        var host = (ui.scanHosts || [])[Number(btn.dataset.host)];
        if (!host) break;
        var created = {
          id: uid(), name: host.hostname || ('جهاز ' + host.ip), ip: host.ip,
          os: host.os || '', difficulty: 'متوسطة', status: 'todo',
          notes: 'اتعملت من نتيجة فحص NetScope.', services: host.services,
          steps: stepsFromPlaybooks(host.services), createdAt: Date.now()
        };
        state.machines.push(created);
        ui.machineId = created.id;
        save(); go('machine');
        toast('اتعملت الماشين بخطوات هجوم جاهزة');
        break;
      }
      case 'vault-create': {
        var p1 = $('vaultNewPass').value, p2 = $('vaultNewPass2').value;
        if (p1.length < 8) { toast('كلمة المرور لازم 8 حروف على الأقل'); break; }
        if (p1 !== p2) { toast('كلمتين المرور مش زي بعض'); break; }
        vaultEncrypt(p1, VERIFIER_TEXT).then(function (box) {
          state.vault.verifier = box;
          state.vault.notes = [];
          vaultSession.password = p1;
          vaultSession.notes = [];
          return persistVaultNotes();
        }).then(function () {
          armVaultTimer(); renderVault();
          toast('الخزنة اتعملت واتفتحت');
        }).catch(function () { toast('التشفير مش متاح في المتصفح ده، جرّب نسخة الـAPK'); });
        break;
      }
      case 'vault-unlock': {
        var pass = $('vaultPass').value;
        if (!pass) { toast('اكتب كلمة المرور'); break; }
        openVaultWith(pass).catch(function () { toast('كلمة المرور غلط'); });
        break;
      }
      case 'vault-lock': lockVault(); break;
      case 'vault-export':
        downloadText('cyberlab-vault-encrypted-' + today() + '.json',
          JSON.stringify({ verifier: state.vault.verifier, notes: state.vault.notes }, null, 2),
          'application/json');
        toast('نزّلت نسخة الخزنة المشفرة');
        break;
      case 'vault-add-note':
        openModal('<h2>ملاحظة سرية</h2>' +
          '<div class="field"><label for="noteTitle">العنوان *</label><input id="noteTitle" type="text"></div>' +
          '<div class="field"><label for="noteBody">المحتوى</label><textarea id="noteBody" style="min-height:140px"></textarea></div>' +
          '<div class="modal-actions">' +
          '<button type="button" class="btn btn-primary" data-action="vault-save-note">احفظ مشفرة</button>' +
          '<button type="button" class="btn" data-action="close-modal">إلغاء</button></div>');
        break;
      case 'vault-save-note': {
        var nTitle = $('noteTitle').value.trim();
        if (!nTitle) { toast('اكتب عنوان الملاحظة'); break; }
        vaultSession.notes.unshift({ id: uid(), title: nTitle,
          body: $('noteBody').value, date: today() });
        persistVaultNotes().then(function () {
          armVaultTimer(); closeModal(); renderVault();
          toast('اتحفظت الملاحظة مشفرة');
        }).catch(function () { toast('الحفظ فشل'); });
        break;
      }
      case 'vault-copy-note': {
        var note = (vaultSession.notes || []).find(function (n) { return n.id === btn.dataset.note; });
        if (note) copyText(note.title + '\n' + note.body, 'اتنسخت الملاحظة');
        break;
      }
      case 'vault-delete-note':
        vaultSession.notes = (vaultSession.notes || [])
          .filter(function (n) { return n.id !== btn.dataset.note; });
        persistVaultNotes().then(function () { armVaultTimer(); renderVault(); });
        break;
      case 'theme':
        state.settings.theme = btn.dataset.theme;
        save(); applyScene(); renderSettings();
        break;
      case 'graphics':
        state.settings.graphics = btn.dataset.graphics;
        save(); applyScene(); renderSettings();
        toast('الجرافيك بقى ' + btn.dataset.graphics);
        break;
      case 'set-lang':
        state.settings.lang = btn.dataset.lang === 'en' ? 'en' : 'ar';
        save();
        renderView();
        toast(state.settings.lang === 'en' ? 'Language: English' : 'اللغة: العربية');
        break;
      case 'check-updates':
        if (window.AndroidBridge && window.AndroidBridge.checkForUpdates) {
          toast('بشيّك على GitHub…');
          window.AndroidBridge.checkForUpdates();
        } else {
          toast('التحديثات التلقائية شغالة في تطبيق الفون بس');
        }
        break;
      case 'save-profile':
        state.profile = { name: $('profileName').value.trim(),
          title: $('profileTitle').value.trim(), bio: $('profileBio').value.trim() };
        save(); renderSettings(); toast('اتحفظ البروفايل');
        break;
      case 'export': exportData(); break;
      case 'import': importMode = 'backup'; $('importFile').click(); break;
      case 'reset':
        if (confirm('Reset هيمسح كل الماشينز والخزنة من الفون ده. هنزّل نسخة احتياطية الأول. أكمل؟')) {
          exportData();
          lockVault(true);
          var keepSettings = state.settings;
          state = seedState();
          state.settings = keepSettings;
          state.machines = [];
          state.vault = { verifier: null, notes: [], count: 0 };
          state.profile = { name: '', title: '', bio: '' };
          save(); applyScene(); go('dashboard');
          toast('اتعمل Reset');
        }
        break;
    }
  });

  $('quickAddTop').addEventListener('click', function () { openMachineModal(null); });

  window.__clBack = function () {
    if (!$('modalBackdrop').classList.contains('hidden')) { closeModal(); return true; }
    if (ui.view === 'machine') { go('machines'); return true; }
    if (ui.view !== 'dashboard') { go('dashboard'); return true; }
    return false;
  };

  applyScene();
  go('dashboard');
})();
