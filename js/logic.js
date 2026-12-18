/* CyberLab - pure logic (browser + Node, no dependencies).
   Lab playbooks, Nmap XML parsing, service risk rules, report builder.
   For authorized lab targets only (your own machines / course labs). */
(function (global) {
  'use strict';

  /* ---------- attack playbooks, from the course material ----------
     Each playbook matches services by port/name/version and carries
     ordered steps. {IP} in commands is replaced with the machine IP. */
  var PLAYBOOKS = [
    {
      id: 'recon', title: 'استطلاع وفحص (Recon)', always: true,
      match: function () { return true; },
      steps: [
        { title: 'اكتشاف الجهاز والتأكد إنه شغال', cmd: 'ping -c 3 {IP}',
          expect: 'ردود ICMP يعني الجهاز صاحي على الشبكة' },
        { title: 'فحص سريع لأهم البورتات', cmd: 'nmap -F {IP}',
          expect: 'قائمة بالبورتات المفتوحة الشائعة' },
        { title: 'فحص شامل بالإصدارات ونظام التشغيل', cmd: 'nmap -sV -O {IP}',
          expect: 'اسم وإصدار كل خدمة، وده اللي بيحدد الهجوم المناسب' },
        { title: 'حفظ نتيجة الفحص ملف عشان تستوردها هنا', cmd: 'nmap -sV -oX scan.xml {IP}',
          expect: 'ملف scan.xml تستورده في قسم الفحص في CyberLab' },
        { title: 'فحص SYN بـHping لبورت معين', cmd: 'sudo hping3 -S -p 22 -c 3 {IP}',
          expect: 'SA يعني البورت مفتوح، RA يعني مقفول' }
      ]
    },
    {
      id: 'vsftpd', title: 'vsftpd 2.3.4 Backdoor (FTP)',
      match: function (s) { return /vsftpd/i.test(s.version || '') || (s.port === 21 && /2\.3\.4/.test(s.version || '')); },
      steps: [
        { title: 'التأكد من إصدار vsftpd', cmd: 'nmap -sV -p 21 {IP}',
          expect: 'لازم يظهر vsftpd 2.3.4 بالظبط، دي النسخة اللي فيها الباب الخلفي' },
        { title: 'فتح Metasploit', cmd: 'msfconsole', expect: 'تظهر واجهة msf6 >' },
        { title: 'اختيار الـExploit', cmd: 'use exploit/unix/ftp/vsftpd_234_backdoor', expect: '' },
        { title: 'تحديد الهدف', cmd: 'set RHOSTS {IP}', expect: '' },
        { title: 'تشغيل الهجوم', cmd: 'run', expect: 'جلسة Shell مفتوحة على الجهاز' },
        { title: 'التأكد من الصلاحيات', cmd: 'whoami && id', expect: 'root يعني نجحت بأعلى صلاحية' }
      ]
    },
    {
      id: 'samba', title: 'Samba usermap_script (SMB)',
      match: function (s) { return s.port === 139 || s.port === 445 || /samba|netbios|microsoft-ds/i.test((s.service || '') + ' ' + (s.version || '')); },
      steps: [
        { title: 'معرفة إصدار Samba', cmd: 'nmap -sV -p 139,445 {IP}',
          expect: 'Samba 3.0.x هي النسخ المصابة بـusermap_script' },
        { title: 'فتح Metasploit', cmd: 'msfconsole', expect: '' },
        { title: 'اختيار الـExploit', cmd: 'use exploit/multi/samba/usermap_script', expect: '' },
        { title: 'تحديد الهدف', cmd: 'set RHOSTS {IP}', expect: '' },
        { title: 'تشغيل الهجوم', cmd: 'run', expect: 'جلسة على الجهاز بصلاحيات root غالبًا' },
        { title: 'التأكد من الصلاحيات', cmd: 'whoami && id', expect: 'root' }
      ]
    },
    {
      id: 'ssh-hydra', title: 'Hydra على SSH (كلمات مرور ضعيفة)',
      match: function (s) { return s.port === 22 || /ssh/i.test(s.service || ''); },
      steps: [
        { title: 'اعمل ملف اليوزرز بنفسك', cmd: 'nano users.txt',
          expect: 'اكتب يوزر في كل سطر، واحفظ بـCtrl+O وبعدين Ctrl+X' },
        { title: 'اعمل ملف كلمات المرور بنفسك', cmd: 'nano passwords.txt',
          expect: 'كلمة مرور في كل سطر' },
        { title: 'هجوم Hydra على SSH', cmd: 'hydra -L users.txt -P passwords.txt ssh://{IP}',
          expect: 'سطر فيه login وpassword يعني لقيت بيانات دخول صح' },
        { title: 'الدخول بالبيانات اللي لقيتها', cmd: 'ssh USER@{IP}',
          expect: 'استبدل USER باليوزر اللي ظهر في نتيجة Hydra' }
      ]
    },
    {
      id: 'ftp-hydra', title: 'Hydra على FTP',
      match: function (s) { return s.port === 21 || /^ftp/i.test(s.service || ''); },
      steps: [
        { title: 'تجربة دخول Anonymous الأول', cmd: 'ftp {IP}',
          expect: 'جرّب يوزر anonymous وباسورد فاضي أو أي إيميل' },
        { title: 'هجوم Hydra على FTP', cmd: 'hydra -L users.txt -P passwords.txt ftp://{IP}',
          expect: 'بيانات دخول صح لو ظهرت في النتيجة' }
      ]
    },
    {
      id: 'mysql', title: 'MySQL ببيانات ضعيفة',
      match: function (s) { return s.port === 3306 || /mysql/i.test(s.service || ''); },
      steps: [
        { title: 'تجربة دخول root من غير باسورد', cmd: 'mysql -h {IP} -u root',
          expect: 'لو دخلت على طول فدي ثغرة إعدادات خطيرة' },
        { title: 'أو من Metasploit', cmd: 'use auxiliary/scanner/mysql/mysql_login', expect: '' },
        { title: 'تحديد الهدف وتشغيل الفحص', cmd: 'set RHOSTS {IP}\nrun',
          expect: 'نتيجة فيها بيانات دخول ناجحة' }
      ]
    },
    {
      id: 'postgres', title: 'PostgreSQL ببيانات ضعيفة',
      match: function (s) { return s.port === 5432 || /postgres/i.test(s.service || ''); },
      steps: [
        { title: 'فحص بيانات الدخول من Metasploit', cmd: 'use auxiliary/scanner/postgres/postgres_login', expect: '' },
        { title: 'تحديد الهدف وتشغيل الفحص', cmd: 'set RHOSTS {IP}\nrun', expect: '' }
      ]
    },
    {
      id: 'tomcat', title: 'Tomcat Manager',
      match: function (s) { return /tomcat/i.test(s.version || '') || s.port === 8180; },
      steps: [
        { title: 'فتح صفحة المدير في المتصفح', cmd: 'http://{IP}:8180/manager/html',
          expect: 'صفحة تسجيل دخول المدير' },
        { title: 'تجربة بيانات افتراضية', cmd: 'tomcat / tomcat',
          expect: 'أشهر بيانات افتراضية، جرّب كمان admin/admin' },
        { title: 'أو فحص من Metasploit', cmd: 'use auxiliary/scanner/http/tomcat_mgr_login', expect: '' },
        { title: 'تحديد الهدف والتشغيل', cmd: 'set RHOSTS {IP}\nset RPORT 8180\nrun', expect: '' }
      ]
    },
    {
      id: 'distcc', title: 'DistCC RCE',
      match: function (s) { return s.port === 3632 || /distcc/i.test((s.service || '') + ' ' + (s.version || '')); },
      steps: [
        { title: 'فتح Metasploit', cmd: 'msfconsole', expect: '' },
        { title: 'اختيار الـExploit', cmd: 'use exploit/unix/misc/distcc_exec', expect: '' },
        { title: 'تحديد الهدف والتشغيل', cmd: 'set RHOSTS {IP}\nrun', expect: 'جلسة Shell' }
      ]
    },
    {
      id: 'unrealircd', title: 'UnrealIRCd Backdoor',
      match: function (s) { return /unreal/i.test(s.version || '') || s.port === 6667; },
      steps: [
        { title: 'فتح Metasploit', cmd: 'msfconsole', expect: '' },
        { title: 'اختيار الـExploit', cmd: 'use exploit/unix/irc/unreal_ircd_3281_backdoor', expect: '' },
        { title: 'تحديد الهدف والتشغيل', cmd: 'set RHOSTS {IP}\nrun', expect: 'جلسة Shell' }
      ]
    },
    {
      id: 'vnc', title: 'VNC بباسورد ضعيف',
      match: function (s) { return s.port === 5900 || /vnc/i.test(s.service || ''); },
      steps: [
        { title: 'فحص باسورد VNC من Metasploit', cmd: 'use auxiliary/scanner/vnc/vnc_login', expect: '' },
        { title: 'تحديد الهدف والتشغيل', cmd: 'set RHOSTS {IP}\nrun',
          expect: 'على Metasploitable الباسورد المشهور هو password' }
      ]
    },
    {
      id: 'post', title: 'ما بعد الاختراق (Post-Exploitation)', always: true,
      match: function () { return true; },
      steps: [
        { title: 'أنا مين وصلاحياتي إيه', cmd: 'whoami && id && hostname', expect: '' },
        { title: 'معلومات النظام', cmd: 'uname -a && cat /etc/os-release', expect: '' },
        { title: 'اليوزرز على الجهاز', cmd: 'cat /etc/passwd', expect: '' },
        { title: 'ملف الهاشات (محتاج root)', cmd: 'cat /etc/shadow',
          expect: 'انسخ سطر اليوزر عشان تكسره بـJohn' },
        { title: 'كسر الهاش بـJohn', cmd: 'john --wordlist=passwords.txt hash.txt',
          expect: 'اعمل hash.txt بنفسك بـnano وحط فيه سطر الهاش' },
        { title: 'عرض النتيجة', cmd: 'john --show hash.txt', expect: 'الباسورد ظاهر جنب اليوزر' }
      ]
    }
  ];

  function playbooksFor(services) {
    var list = services || [];
    return PLAYBOOKS.filter(function (p) {
      if (p.always) return true;
      return list.some(function (s) { return p.match(s); });
    });
  }

  function fillIp(cmd, ip) {
    return String(cmd || '').split('{IP}').join(ip || 'TARGET_IP');
  }

  /* ---------- service risk rules ---------- */
  var RISK_RULES = [
    { test: function (s) { return /vsftpd 2\.3\.4/i.test(s.version || ''); },
      level: 'critical', why: 'vsftpd 2.3.4 فيها باب خلفي معروف بيدي root على طول' },
    { test: function (s) { return s.port === 23 || /telnet/i.test(s.service || ''); },
      level: 'critical', why: 'Telnet بيبعت كل حاجة من غير تشفير، بما فيها الباسوردات' },
    { test: function (s) { return s.port === 21 || /^ftp/i.test(s.service || ''); },
      level: 'high', why: 'FTP من غير تشفير، وغالبًا بيقبل دخول Anonymous أو باسوردات ضعيفة' },
    { test: function (s) { return (s.port === 139 || s.port === 445) && /samba.*3\.0/i.test(s.version || ''); },
      level: 'critical', why: 'Samba 3.0.x مصابة بثغرة usermap_script اللي بتدي root' },
    { test: function (s) { return s.port === 139 || s.port === 445; },
      level: 'medium', why: 'SMB مفتوح: مشاركات ملفات ومعلومات عن الجهاز، ولازم يتقفل من بره الشبكة' },
    { test: function (s) { return s.port === 3306 || /mysql/i.test(s.service || ''); },
      level: 'high', why: 'MySQL مكشوف على الشبكة، وغالبًا root من غير باسورد أو بباسورد ضعيف' },
    { test: function (s) { return s.port === 5432 || /postgres/i.test(s.service || ''); },
      level: 'high', why: 'PostgreSQL مكشوف على الشبكة وبياناته الافتراضية ضعيفة' },
    { test: function (s) { return s.port === 5900 || /vnc/i.test(s.service || ''); },
      level: 'high', why: 'VNC بيدي تحكم كامل في الشاشة، وباسورده غالبًا ضعيف' },
    { test: function (s) { return s.port === 3632 || /distcc/i.test(s.service || ''); },
      level: 'critical', why: 'DistCC بيقبل أوامر تنفيذ عن بعد من غير تحقق كفاية' },
    { test: function (s) { return /unreal/i.test(s.version || ''); },
      level: 'critical', why: 'UnrealIRCd المصابة فيها باب خلفي معروف' },
    { test: function (s) { return s.port === 8180 || /tomcat/i.test(s.version || ''); },
      level: 'medium', why: 'Tomcat Manager ببيانات افتراضية ممكن يرفع ملفات وينفذ كود' },
    { test: function (s) { return s.port === 22 || /ssh/i.test(s.service || ''); },
      level: 'low', why: 'SSH آمن نسبيًا، الخطر بس لو الباسوردات ضعيفة وقابلة للتخمين' },
    { test: function (s) { return s.port === 80 || /^http/i.test(s.service || ''); },
      level: 'low', why: 'HTTP من غير تشفير، شوف إصدار السيرفر والصفحات المتاحة' }
  ];
  var RISK_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function assessService(service) {
    for (var i = 0; i < RISK_RULES.length; i++) {
      if (RISK_RULES[i].test(service)) {
        return { level: RISK_RULES[i].level, why: RISK_RULES[i].why };
      }
    }
    return { level: 'info', why: 'خدمة مفتوحة، راجع إصدارها وإعداداتها' };
  }
  function assessServices(services) {
    return (services || []).map(function (s) {
      var a = assessService(s);
      return { port: s.port, protocol: s.protocol || 'tcp', service: s.service || '',
        version: s.version || '', level: a.level, why: a.why };
    }).sort(function (a, b) {
      return RISK_ORDER[a.level] - RISK_ORDER[b.level] || a.port - b.port;
    });
  }
  function riskScore(services) {
    var weights = { critical: 40, high: 20, medium: 10, low: 3, info: 1 };
    var score = assessServices(services).reduce(function (sum, s) {
      return sum + (weights[s.level] || 0);
    }, 0);
    return Math.min(100, score);
  }

  /* ---------- Nmap XML parsing (regex based, no DOM needed) ---------- */
  function attr(tag, name) {
    var m = new RegExp(name + '="([^"]*)"').exec(tag || '');
    return m ? m[1] : '';
  }
  function decodeXml(s) {
    return String(s || '')
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  }
  function parseNmapXml(xml) {
    var text = String(xml || '');
    if (text.indexOf('<nmaprun') === -1 && text.indexOf('<host') === -1) {
      return { ok: false, error: 'not-nmap-xml', hosts: [] };
    }
    var hosts = [];
    var hostBlocks = text.split(/<host[\s>]/).slice(1);
    hostBlocks.forEach(function (block) {
      var statusTag = (/<status[^>]*>/.exec(block) || [''])[0];
      if (/state="down"/.test(statusTag)) return;
      var ip = '';
      var addrRe = /<address[^>]*>/g, addrTag;
      while ((addrTag = addrRe.exec(block)) !== null) {
        if (/addrtype="ipv4"/.test(addrTag[0]) || !ip) ip = attr(addrTag[0], 'addr');
      }
      if (!ip) return;
      var hostname = decodeXml(attr((/<hostname\s[^>]*>/.exec(block) || [''])[0], 'name'));
      var os = decodeXml(attr((/<osmatch[^>]*>/.exec(block) || [''])[0], 'name'));
      var services = [];
      var portRe = /<port\s[^>]*>([\s\S]*?)<\/port>/g, portMatch;
      while ((portMatch = portRe.exec(block)) !== null) {
        var openTag = portMatch[0].slice(0, portMatch[0].indexOf('>') + 1);
        var inner = portMatch[1];
        var stateTag = (/<state[^>]*>/.exec(inner) || [''])[0];
        if (!/state="open"/.test(stateTag)) continue;
        var serviceTag = (/<service[^>]*>/.exec(inner) || [''])[0];
        var version = [attr(serviceTag, 'product'), attr(serviceTag, 'version'),
          attr(serviceTag, 'extrainfo')].filter(Boolean).join(' ');
        services.push({
          port: Number(attr(openTag, 'portid')) || 0,
          protocol: attr(openTag, 'protocol') || 'tcp',
          service: decodeXml(attr(serviceTag, 'name')),
          version: decodeXml(version)
        });
      }
      hosts.push({ ip: ip, hostname: hostname, os: os, services: services });
    });
    return { ok: hosts.length > 0, error: hosts.length ? null : 'no-hosts', hosts: hosts };
  }

  /* ---------- progress + report ---------- */
  function machineProgress(machine) {
    var steps = (machine && machine.steps) || [];
    var done = steps.filter(function (s) { return s.done; }).length;
    return { done: done, total: steps.length,
      percent: steps.length ? Math.round((done / steps.length) * 100) : 0 };
  }

  function buildReport(machine, author, dateStr) {
    var lines = [];
    lines.push('# تقرير لاب: ' + machine.name);
    lines.push('');
    lines.push('- **الهدف (IP):** `' + machine.ip + '`');
    if (machine.os) lines.push('- **نظام التشغيل:** ' + machine.os);
    if (machine.difficulty) lines.push('- **المستوى:** ' + machine.difficulty);
    if (author) lines.push('- **إعداد:** ' + author);
    if (dateStr) lines.push('- **التاريخ:** ' + dateStr);
    var prog = machineProgress(machine);
    lines.push('- **التقدم:** ' + prog.done + '/' + prog.total + ' خطوة (' + prog.percent + '%)');
    lines.push('');
    lines.push('> تقرير تعليمي على ماشين لاب مصرح بيها (جهازي / لاب الكلية).');
    lines.push('');
    if ((machine.services || []).length) {
      lines.push('## الخدمات المكتشفة');
      lines.push('');
      lines.push('| البورت | الخدمة | الإصدار | الخطورة | السبب |');
      lines.push('|---|---|---|---|---|');
      assessServices(machine.services).forEach(function (s) {
        lines.push('| ' + s.port + '/' + s.protocol + ' | ' + (s.service || '-') +
          ' | ' + (s.version || '-') + ' | ' + s.level + ' | ' + s.why + ' |');
      });
      lines.push('');
    }
    lines.push('## خطوات الهجوم');
    lines.push('');
    var currentPlaybook = null;
    (machine.steps || []).forEach(function (step, i) {
      if (step.playbook && step.playbook !== currentPlaybook) {
        currentPlaybook = step.playbook;
        lines.push('### ' + currentPlaybook);
        lines.push('');
      }
      lines.push((i + 1) + '. ' + (step.done ? '✅' : '⬜') + ' **' + step.title + '**');
      if (step.cmd) {
        lines.push('');
        lines.push('   ```bash');
        fillIp(step.cmd, machine.ip).split('\n').forEach(function (l) {
          lines.push('   ' + l);
        });
        lines.push('   ```');
      }
      if (step.expect) lines.push('   - النتيجة المتوقعة: ' + step.expect);
      if (step.note) lines.push('   - ملاحظة: ' + step.note);
      lines.push('');
    });
    if (machine.notes) {
      lines.push('## ملاحظات');
      lines.push('');
      lines.push(machine.notes);
      lines.push('');
    }
    lines.push('## الدفاع والوقاية');
    lines.push('');
    lines.push('- حدّث الخدمات القديمة واقفل أي بورت مش محتاجه.');
    lines.push('- استخدم كلمات مرور قوية وعطّل الدخول الافتراضي وAnonymous.');
    lines.push('- شغّل الخدمات المشفرة بس (SSH/HTTPS بدل Telnet/FTP/HTTP).');
    lines.push('- راجع صلاحيات المشاركات وقواعد البيانات وما تعرضهاش على الشبكة.');
    lines.push('');
    return lines.join('\n');
  }

  /* ---------- command cheat sheet ---------- */
  var COMMANDS = [
    { cat: 'Nmap', title: 'اكتشاف أجهزة الشبكة', cmd: 'nmap -sn 192.168.1.0/24', desc: 'مين صاحي على الشبكة' },
    { cat: 'Nmap', title: 'فحص سريع', cmd: 'nmap -F {IP}', desc: 'أهم 100 بورت' },
    { cat: 'Nmap', title: 'فحص شامل بالإصدارات', cmd: 'nmap -sV -O {IP}', desc: 'إصدار كل خدمة ونظام التشغيل' },
    { cat: 'Nmap', title: 'فحص كل البورتات', cmd: 'nmap -p- {IP}', desc: 'كل الـ65535 بورت، بياخد وقت' },
    { cat: 'Nmap', title: 'فحص عدواني', cmd: 'nmap -A {IP}', desc: 'إصدارات + نظام + سكربتات + traceroute' },
    { cat: 'Nmap', title: 'حفظ النتيجة XML', cmd: 'nmap -sV -oX scan.xml {IP}', desc: 'لاستيرادها في CyberLab' },
    { cat: 'Hping', title: 'بينج ICMP', cmd: 'sudo hping3 -1 -c 3 {IP}', desc: 'الجهاز صاحي؟' },
    { cat: 'Hping', title: 'فحص SYN لبورت', cmd: 'sudo hping3 -S -p 22 -c 3 {IP}', desc: 'SA مفتوح، RA مقفول' },
    { cat: 'Hping', title: 'فحص UDP', cmd: 'sudo hping3 -2 -p 53 -c 3 {IP}', desc: 'لبورتات UDP زي DNS' },
    { cat: 'Metasploit', title: 'فتح الكونسول', cmd: 'msfconsole', desc: '' },
    { cat: 'Metasploit', title: 'بحث عن موديول', cmd: 'search vsftpd', desc: 'غيّر كلمة البحث حسب الخدمة' },
    { cat: 'Metasploit', title: 'اختيار موديول', cmd: 'use exploit/unix/ftp/vsftpd_234_backdoor', desc: '' },
    { cat: 'Metasploit', title: 'عرض الإعدادات', cmd: 'show options', desc: 'إيه المطلوب قبل التشغيل' },
    { cat: 'Metasploit', title: 'تحديد الهدف', cmd: 'set RHOSTS {IP}', desc: '' },
    { cat: 'Metasploit', title: 'تشغيل', cmd: 'run', desc: 'أو exploit' },
    { cat: 'Metasploit', title: 'الجلسات المفتوحة', cmd: 'sessions -l', desc: '' },
    { cat: 'Hydra', title: 'هجوم SSH', cmd: 'hydra -L users.txt -P passwords.txt ssh://{IP}', desc: 'اعمل الملفين بنفسك بـnano' },
    { cat: 'Hydra', title: 'هجوم FTP', cmd: 'hydra -L users.txt -P passwords.txt ftp://{IP}', desc: '' },
    { cat: 'Hydra', title: 'يوزر واحد معروف', cmd: 'hydra -l admin -P passwords.txt ssh://{IP}', desc: '-l ليوزر واحد، -L لملف يوزرز' },
    { cat: 'John', title: 'كسر هاش', cmd: 'john --wordlist=passwords.txt hash.txt', desc: 'اعمل hash.txt بنفسك بـnano' },
    { cat: 'John', title: 'عرض اللي اتكسر', cmd: 'john --show hash.txt', desc: '' },
    { cat: 'OpenSSL', title: 'هاش SHA-256 لملف', cmd: 'sha256sum file.txt', desc: 'أو md5sum' },
    { cat: 'OpenSSL', title: 'تشفير ملف AES-256', cmd: 'openssl enc -aes-256-cbc -salt -in file.txt -out file.enc', desc: 'هيطلب كلمة مرور' },
    { cat: 'OpenSSL', title: 'فك تشفير ملف', cmd: 'openssl enc -d -aes-256-cbc -in file.enc -out file.txt', desc: '' },
    { cat: 'Linux', title: 'أنا مين', cmd: 'whoami && id', desc: '' },
    { cat: 'Linux', title: 'معلومات النظام', cmd: 'uname -a', desc: '' },
    { cat: 'Linux', title: 'البورتات المستمعة', cmd: 'ss -tulpn', desc: 'على جهازك أو بعد الدخول' }
  ];
  function searchCommands(query) {
    var q = String(query || '').trim().toLowerCase();
    if (!q) return COMMANDS.slice();
    return COMMANDS.filter(function (c) {
      return (c.cat + ' ' + c.title + ' ' + c.cmd + ' ' + c.desc)
        .toLowerCase().indexOf(q) !== -1;
    });
  }

  var api = {
    PLAYBOOKS: PLAYBOOKS, playbooksFor: playbooksFor, fillIp: fillIp,
    assessService: assessService, assessServices: assessServices,
    riskScore: riskScore, parseNmapXml: parseNmapXml,
    machineProgress: machineProgress, buildReport: buildReport,
    COMMANDS: COMMANDS, searchCommands: searchCommands
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.CLLogic = api;
})(typeof window !== 'undefined' ? window : globalThis);
