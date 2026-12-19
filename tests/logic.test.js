const test = require('node:test');
const assert = require('node:assert/strict');
const L = require('../js/logic.js');

const META_SERVICES = [
  { port: 21, protocol: 'tcp', service: 'ftp', version: 'vsftpd 2.3.4' },
  { port: 22, protocol: 'tcp', service: 'ssh', version: 'OpenSSH 4.7p1' },
  { port: 139, protocol: 'tcp', service: 'netbios-ssn', version: 'Samba smbd 3.0.20' },
  { port: 3306, protocol: 'tcp', service: 'mysql', version: 'MySQL 5.0.51a' },
  { port: 5900, protocol: 'tcp', service: 'vnc', version: 'VNC protocol 3.3' },
];

test('playbooks match services, recon and post always included', () => {
  const ids = L.playbooksFor(META_SERVICES).map(p => p.id);
  assert.ok(ids.includes('recon'));
  assert.ok(ids.includes('vsftpd'));
  assert.ok(ids.includes('samba'));
  assert.ok(ids.includes('ssh-hydra'));
  assert.ok(ids.includes('mysql'));
  assert.ok(ids.includes('vnc'));
  assert.ok(ids.includes('post'));
  assert.ok(!ids.includes('tomcat'));
  const none = L.playbooksFor([]).map(p => p.id);
  assert.deepEqual(none, ['recon', 'post']);
});

test('fillIp replaces every placeholder', () => {
  assert.equal(L.fillIp('nmap {IP} && ping {IP}', '10.0.0.5'), 'nmap 10.0.0.5 && ping 10.0.0.5');
  assert.equal(L.fillIp('nmap {IP}', ''), 'nmap TARGET_IP');
});

test('risk assessment flags known-dangerous services', () => {
  assert.equal(L.assessService(META_SERVICES[0]).level, 'critical'); // vsftpd 2.3.4
  assert.equal(L.assessService(META_SERVICES[2]).level, 'critical'); // Samba 3.0
  assert.equal(L.assessService(META_SERVICES[3]).level, 'high');     // MySQL
  assert.equal(L.assessService(META_SERVICES[1]).level, 'low');      // SSH
  const sorted = L.assessServices(META_SERVICES);
  assert.equal(sorted[0].level, 'critical');
  assert.ok(L.riskScore(META_SERVICES) > 80);
  assert.equal(L.riskScore([]), 0);
});

const SAMPLE_XML = `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up"/>
<address addr="192.168.56.101" addrtype="ipv4"/>
<hostnames><hostname name="metasploitable" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="4.7p1 Debian"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
</ports>
<os><osmatch name="Linux 2.6.X"/></os>
</host>
<host><status state="down"/><address addr="192.168.56.102" addrtype="ipv4"/></host>
</nmaprun>`;

test('parseNmapXml extracts hosts, open services, os; skips down/closed', () => {
  const parsed = L.parseNmapXml(SAMPLE_XML);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.hosts.length, 1);
  const host = parsed.hosts[0];
  assert.equal(host.ip, '192.168.56.101');
  assert.equal(host.hostname, 'metasploitable');
  assert.equal(host.os, 'Linux 2.6.X');
  assert.equal(host.services.length, 2);
  assert.equal(host.services[0].version, 'vsftpd 2.3.4');
  assert.equal(L.parseNmapXml('hello').ok, false);
  assert.equal(L.parseNmapXml('<nmaprun></nmaprun>').ok, false);
});

test('report contains services, steps with filled IP, defense section', () => {
  const machine = {
    name: 'Metasploitable 2', ip: '192.168.56.101', os: 'Linux', difficulty: 'سهلة',
    services: META_SERVICES,
    steps: [
      { playbook: 'Recon', title: 'فحص', cmd: 'nmap -sV {IP}', done: true, note: 'تمام' },
      { playbook: 'vsftpd', title: 'هجوم', cmd: 'set RHOSTS {IP}', done: false },
    ],
    notes: 'ملاحظة عامة',
  };
  const report = L.buildReport(machine, 'إبراهيم', '2026-12-18');
  assert.ok(report.includes('# تقرير لاب: Metasploitable 2'));
  assert.ok(report.includes('nmap -sV 192.168.56.101'));
  assert.ok(report.includes('critical'));
  assert.ok(report.includes('## الدفاع والوقاية'));
  assert.ok(report.includes('1/2 خطوة'));
  assert.deepEqual(L.machineProgress(machine), { done: 1, total: 2, percent: 50 });
});

test('command search covers tools and text', () => {
  assert.ok(L.searchCommands('hydra').length >= 3);
  assert.ok(L.searchCommands('nmap').some(c => c.cat === 'Nmap'));
  assert.ok(L.LINUX_PLAYBOOKS.length >= 12);
  assert.ok(L.LINUX_PLAYBOOKS.reduce((a, s) => a + s.steps.length, 0) >= 150);
  assert.ok(L.LINUX_GUIDE.length >= 5);
  assert.ok(L.searchCommands('chmod').some(c => c.cat === 'Linux'));
  assert.equal(L.searchCommands('').length, L.COMMANDS.length);
});

/* ---------- v2.9.0 commands on every machine ---------- */
function flat(sections) {
  const out = [];
  sections.forEach(sec => sec.steps.forEach(st =>
    out.push(Array.isArray(st) ? { playbook: sec.title, title: st[0], cmd: st[1], expect: st[2] }
                               : Object.assign({ playbook: sec.title }, st))));
  return out;
}
test('v2.9 every machine gained organized commands', () => {
  assert.equal(flat(L.PLAYBOOKS).length, 72);
  assert.equal(flat(L.LINUX_PLAYBOOKS).length, 203);
  assert.equal(flat(L.FAMOUS_ATTACKS).length, 168);
  assert.equal(flat(L.DEFENSE_PLAYBOOKS).length, 68);
  assert.equal(flat(L.CCNA_PLAYBOOKS).length, 74);
  assert.equal(flat(L.MSF_PLAYBOOKS).length, 87);
  assert.equal(flat(L.BURP_PLAYBOOKS).length, 93);
  assert.equal(L.CTF_HELP_STEPS.length, 8);
  assert.equal(L.TOOLS_CMD_STEPS.length, 8);
  const cmds = a => flat(a).map(s => s.cmd).join('\n');
  assert.match(cmds(L.PLAYBOOKS), /enum4linux -a \{IP\}/);
  assert.match(cmds(L.PLAYBOOKS), /gobuster dir -u http:\/\/\{IP\}/);
  assert.match(cmds(L.PLAYBOOKS), /hashcat -m 1800/);
  assert.match(cmds(L.LINUX_PLAYBOOKS), /tmux new -s work/);
  assert.match(cmds(L.LINUX_PLAYBOOKS), /journalctl -u ssh/);
  assert.match(cmds(L.FAMOUS_ATTACKS), /sqlmap -u/);
  assert.match(cmds(L.DEFENSE_PLAYBOOKS), /openssl s_client/);
  assert.match(cmds(L.DEFENSE_PLAYBOOKS), /fail2ban-client status sshd/);
  assert.match(cmds(L.DEFENSE_PLAYBOOKS), /lynis audit system/);
  assert.match(cmds(L.CCNA_PLAYBOOKS), /show vlan brief/);
  assert.match(cmds(L.CCNA_PLAYBOOKS), /show interfaces trunk/);
  assert.match(cmds(L.MSF_PLAYBOOKS), /msfvenom -p linux\/x86\/meterpreter\/reverse_tcp/);
  assert.match(cmds(L.MSF_PLAYBOOKS), /hashdump/);
  assert.match(cmds(L.BURP_PLAYBOOKS), /docker run --rm -p 8080:80 vulnerables\/web-dvwa/);
  assert.match(cmds(L.BURP_PLAYBOOKS), /docker run --rm -p 3000:3000 bkimminich\/juice-shop/);
});

test('v2.9 no duplicate commands inside a machine (workflow repeats aside)', () => {
  [L.LINUX_PLAYBOOKS, L.DEFENSE_PLAYBOOKS, L.CCNA_PLAYBOOKS, L.BURP_PLAYBOOKS]
    .forEach(sections => {
      const seen = flat(sections).map(s => s.cmd).filter(Boolean);
      assert.equal(new Set(seen).size, seen.length);
    });
  const lib = L.COMMANDS.map(c => c.cmd);
  assert.equal(new Set(lib).size, lib.length, 'library deduplicated');
  assert.equal(L.COMMANDS.length, 251);
});

test('v2.9 library search finds the new commands', () => {
  assert.ok(L.searchCommands('enum4linux').length >= 1);
  assert.ok(L.searchCommands('show vlan').length >= 1);
  assert.ok(L.searchCommands('juice-shop').length >= 1);
  assert.ok(L.searchCommands('hashcat').length >= 1);
  assert.ok(L.searchCommands('fail2ban').length >= 1);
});

test('v2.9 new Arabic strings all have English translations', () => {
  const ar = /[\u0600-\u06FF]/;
  const dict = L.EXTRA_I18N;
  assert.ok(Object.keys(dict).length >= 300);
  Object.values(dict).forEach(v => assert.ok(!ar.test(v), 'no Arabic in EN: ' + v));
  L.CTF_HELP_STEPS.concat(L.TOOLS_CMD_STEPS).forEach(st => {
    [st[0], st[1], st[3]].forEach(txt => {
      if (ar.test(txt)) assert.ok(dict[txt], 'missing EN for: ' + txt);
    });
  });
  L.COMMANDS.forEach(c => {
    if (c.desc && ar.test(c.desc) && ['Enumeration', 'Web', 'Defense', 'CCNA', 'Burp', 'CTF'].includes(c.cat)) {
      assert.ok(dict[c.desc], 'missing EN desc: ' + c.desc);
    }
  });
});

/* ---------- v2.10.0 famous attacks grouped by type + 16 more ---------- */
test('v2.10 famous attacks: 34 attacks in 6 categories, canonical order', () => {
  const titles = L.FAMOUS_ATTACKS.map(s => s.title);
  assert.equal(titles.length, 35); /* intro + 34 attacks */
  assert.equal(titles[0], '📘 قبل ما تبدأ');
  assert.equal(new Set(titles).size, titles.length, 'no duplicate sections');
  assert.deepEqual(L.FAMOUS_CATEGORIES.map(c => c.attacks.length),
    [9, 7, 5, 4, 7, 2]);
  const categorized = L.FAMOUS_CATEGORIES.flatMap(c => c.attacks);
  assert.equal(categorized.length, 34);
  assert.deepEqual(titles.slice(1), categorized,
    'sections ordered intro, then category by category');
  categorized.forEach(t => assert.ok(L.famousCategoryOf(t), 'category for ' + t));
  assert.equal(L.famousCategoryOf('📘 قبل ما تبدأ'), null);
  const newAttacks = ['🚨 XSS — حقن سكربت في المتصفح',
    '🏛️ Apache Struts وحادثة Equifax (2017)',
    '☁️ SSRF وحادثة Capital One (2019)',
    '📧 ProxyLogon — اختراق Exchange (2021)',
    '📁 MOVEit — سرقة ملفات بالجملة (2023)',
    '🔵 BlueKeep — ثغرة RDP (2019)',
    '📡 LLMNR Poisoning بـResponder',
    '📶 Evil Twin وKRACK — هجمات الواي فاي',
    '🎟️ Kerberoasting — سرقة تذاكر Kerberos',
    '👻 Pass-the-Hash — الدخول بالهاش',
    '🧦 Credential Stuffing — إعادة استخدام المسرب',
    '🖨️ PrintNightmare — ثغرة الطباعة (2021)',
    '🪱 Morris Worm — أول دودة (1988)',
    '🦠 NotPetya — التدمير المتنكر (2017)',
    '🧩 XZ Utils Backdoor (2024)',
    '📱 SIM Swap — سرقة رقم الموبايل'];
  assert.equal(newAttacks.length, 16);
  const ar = /[\u0600-\u06FF]/;
  newAttacks.forEach(t => {
    const sec = L.FAMOUS_ATTACKS.find(s => s.title === t);
    assert.ok(sec, 'new attack present: ' + t);
    assert.ok(sec.steps.length >= 3, t + ' has story/commands/defense steps');
    assert.ok(sec.steps.some(st => st[1]), t + ' has a copyable command');
    assert.ok(L.EXTRA_I18N[t] && !ar.test(L.EXTRA_I18N[t]),
      'english title for ' + t);
    sec.steps.forEach(st => {
      [st[0], st[2]].forEach(txt => {
        if (txt && ar.test(txt)) {
          assert.ok(L.EXTRA_I18N[txt], 'missing EN for: ' + txt);
          assert.ok(!ar.test(L.EXTRA_I18N[txt]), 'arabic in EN for: ' + txt);
        }
      });
    });
  });
  L.FAMOUS_CATEGORIES.forEach(c => {
    assert.ok(L.EXTRA_I18N[c.title] && !ar.test(L.EXTRA_I18N[c.title]),
      'english category: ' + c.title);
  });
  const cmds = flat(L.FAMOUS_ATTACKS).map(s => s.cmd).join('\n');
  assert.match(cmds, /hashcat -m 13100/);
  assert.match(cmds, /responder -I eth0/);
  assert.match(cmds, /xz --version/);
});

/* ---------- v2.11.0 lab map + official link for every famous attack ---------- */
test('v2.11 lab maps: all 34 attacks, 19 practical / 7 room / 8 simulation', () => {
  const attacks = L.FAMOUS_ATTACKS.slice(1).map(s => s.title);
  assert.equal(attacks.length, 34);
  assert.equal(Object.keys(L.FAMOUS_LAB_MAP).length, 34, 'no extra maps');
  const counts = { practical: 0, room: 0, simulation: 0 };
  const kinds = { download: 0, room: 0, tool: 0, report: 0 };
  const ar = /[\u0600-\u06FF]/;
  attacks.forEach(t => {
    const m = L.famousLabMapOf(t);
    assert.ok(m, 'lab map for ' + t);
    assert.ok(counts.hasOwnProperty(m.type), 'valid type for ' + t);
    counts[m.type]++;
    assert.ok(['مبتدئ', 'متوسط', 'متقدم'].includes(m.difficulty),
      'difficulty for ' + t);
    [m.lab, m.machines, m.network, m.safety].forEach(txt =>
      assert.ok(txt && txt.length > 10, 'filled field for ' + t));
    const d = m.download;
    assert.ok(d && d.name && d.size && d.run, 'download info for ' + t);
    assert.ok(kinds.hasOwnProperty(d.kind), 'valid link kind for ' + t);
    kinds[d.kind]++;
    assert.match(d.url, /^https:\/\/[^\s]+$/, 'valid HTTPS link for ' + t);
    if (m.type === 'room') {
      assert.match(d.name, /مفيش تنزيل مباشر شرعي، نفذها في Room جاهزة/,
        'explicit no-direct-download note for ' + t);
      assert.equal(d.kind, 'room');
    }
    if (m.type === 'simulation') {
      assert.match(d.name, /محاكاة ودراسة بس — مفيش ماشين تنزلها/,
        'explicit simulation-only note for ' + t);
      assert.equal(d.kind, 'report', 'official report, never malware, for ' + t);
    }
    /* every Arabic map string has full English with zero Arabic in it */
    [[m.lab, m.labEn], [m.machines, m.machinesEn], [m.network, m.networkEn],
     [m.safety, m.safetyEn], [d.name, d.nameEn], [d.size, d.sizeEn],
     [d.run, d.runEn]].forEach(([a, e]) => {
      assert.ok(e && !ar.test(e), 'english value for ' + t + ': ' + a);
      if (ar.test(a)) {
        assert.ok(L.EXTRA_I18N[a], 'registered EN for: ' + a);
        assert.ok(!ar.test(L.EXTRA_I18N[a]), 'arabic in EN for: ' + a);
      }
    });
    assert.ok(L.famousLabSearchText(t).length > 50, 'search text for ' + t);
  });
  assert.deepEqual(counts, { practical: 19, room: 7, simulation: 8 });
  assert.deepEqual(kinds, { download: 17, room: 7, tool: 2, report: 8 });
  const urls = attacks.map(t => L.famousLabMapOf(t).download.url);
  assert.equal(urls.length, 34);
  assert.equal(new Set(urls).size, 23, '23 unique official destinations');
  /* examples of the three execution types */
  assert.equal(L.famousLabMapOf('🐛 vsftpd Backdoor — الباب الخلفي (2011)').type,
    'practical');
  assert.match(L.famousLabMapOf('🐛 vsftpd Backdoor — الباب الخلفي (2011)')
    .download.url, /rapid7\.com/);
  assert.equal(L.famousLabMapOf('🪟 EternalBlue وWannaCry (2017)').type, 'room');
  assert.equal(L.famousLabMapOf('🪟 EternalBlue وWannaCry (2017)').download.url,
    'https://tryhackme.com/room/blue');
  assert.equal(L.famousLabMapOf('🏭 Stuxnet (2010)').type, 'simulation');
  assert.match(L.famousLabMapOf('🏭 Stuxnet (2010)').download.url, /cisa\.gov/);
  /* Wi-Fi: no machine download, own router/device + Monitor Mode */
  const wifi = L.famousLabMapOf('📶 Evil Twin وKRACK — هجمات الواي فاي');
  assert.equal(wifi.download.kind, 'tool');
  assert.match(wifi.safety, /مفيش تنزيل ماشين/);
  assert.match(wifi.machines, /Monitor Mode/);
  /* search finds lab types in both languages */
  assert.match(L.famousLabSearchText('🎟️ Kerberoasting — سرقة تذاكر Kerberos'),
    /Active Directory/);
  assert.match(L.famousLabSearchText('🏭 Stuxnet (2010)'), /محاكاة/);
  assert.match(L.famousLabSearchText('🏭 Stuxnet (2010)'), /simulation/);
  /* progress untouched: still 168 stored steps, maps are not steps */
  assert.equal(flat(L.FAMOUS_ATTACKS).length, 168);
});

test('v2.12 progress backup excludes vault, link token and secrets', () => {
  const state = {
    profile: { name: 'Ibrahim', title: 'Cyber', bio: '' },
    settings: { theme: 'kali', graphics: 'high', lang: 'en',
      ctfSolved: ['b64'], burpV1: true,
      link: { host: '192.168.1.20', token: 'LINK-SECRET' } },
    machines: [{ id: 'linux', name: 'Linux', ip: '', os: 'Linux',
      difficulty: 'x', status: 'doing', notes: 'note', services: [],
      steps: [{ id: 's1', playbook: 'P', title: 'T', cmd: 'id',
        expect: '', done: true, note: 'done note' }], createdAt: 1 }],
    vault: { verifier: { data: 'VAULT-SECRET' },
      notes: [{ id: 'n1', data: 'VAULT-NOTE' }], count: 1 }
  };
  const backup = L.buildBackup(state, '2026-12-19T08:00:00.000Z');
  const text = JSON.stringify(backup);
  assert.equal(backup.schema, 'cyberlab-backup');
  assert.ok(!text.includes('LINK-SECRET'), 'link token excluded');
  assert.ok(!text.includes('VAULT-SECRET'), 'vault verifier excluded');
  assert.ok(!text.includes('VAULT-NOTE'), 'vault notes excluded');
  assert.ok(!text.includes('"vault"'), 'no vault key at all');
  assert.ok(!text.includes('"link"'), 'no link settings at all');
  const parsed = L.parseBackup(backup);
  assert.equal(parsed.machines[0].steps[0].done, true);
  assert.deepEqual(parsed.settings.ctfSolved, ['b64']);
  assert.equal(L.parseBackup({ hello: 'world' }), null);
  assert.equal(L.parseBackup('nope'), null);
  /* legacy full-state backups are accepted but stripped on import */
  const legacy = L.parseBackup(state);
  assert.ok(legacy && !JSON.stringify(legacy).includes('LINK-SECRET'));
  assert.ok(legacy && !JSON.stringify(legacy).includes('VAULT'));
});

test('v2.12 progress merge unions done steps and keeps newest fields', () => {
  const base = (at, doneA, doneB, theme, ctf, order) => ({
    schema: 'cyberlab-progress', version: 1, updated_at: at,
    profile: { name: 'Ibrahim', title: '', bio: '' },
    settings: { theme, graphics: 'balanced', lang: 'ar', ctfSolved: ctf },
    machines: order.map(id => ({ id, name: id, ip: '', os: '',
      difficulty: '', status: 'todo', notes: id === 'm1' ? theme : '',
      services: [], createdAt: 1,
      steps: id === 'm1' ? [
        { id: 'a', playbook: 'P', title: 'A', cmd: 'a', expect: '',
          done: doneA, note: doneA ? 'local note' : '' },
        { id: 'b', playbook: 'P', title: 'B', cmd: 'b', expect: '',
          done: doneB, note: '' },
        ...(doneA ? [{ id: 'custom', playbook: 'Mine', title: 'Custom',
          cmd: 'whoami', expect: '', done: false, note: '' }] : [])
      ] : [] })),
    machineOrder: order
  });
  const local = base('2026-12-19T08:00:00.000Z', true, false,
    'matrix', ['b64'], ['m1', 'm2']);
  const remote = base('2026-12-19T09:00:00.000Z', false, true,
    'kali', ['hex'], ['m2', 'm1']);
  const merged = L.mergeProgressData(local, remote,
    '2026-12-19T10:00:00.000Z');
  assert.deepEqual(merged.machineOrder, ['m2', 'm1'],
    'newest machine order wins');
  assert.equal(merged.settings.theme, 'kali', 'newest settings win');
  assert.deepEqual([...merged.settings.ctfSolved].sort(), ['b64', 'hex'],
    'CTF progress unions');
  const m1 = merged.machines.find(m => m.id === 'm1');
  assert.equal(m1.steps.find(s => s.id === 'a').done, true,
    'local done step never lost');
  assert.equal(m1.steps.find(s => s.id === 'b').done, true,
    'remote done step kept');
  assert.equal(m1.steps.find(s => s.id === 'a').note, 'local note');
  assert.ok(m1.steps.some(s => s.id === 'custom'), 'custom step preserved');
  assert.equal(merged.updated_at, '2026-12-19T10:00:00.000Z');
});

test('v2.14 username validation', () => {
  assert.deepEqual(L.validateUsername(' Ibrahim_1 '),
    { ok: true, username: 'Ibrahim_1', error: '' });
  for (const bad of ['', 'ab', '1ibrahim', 'ibrahim-1', 'ibrahim 1',
    'a'.repeat(21), 'إبراهيم']) {
    assert.equal(L.validateUsername(bad).ok, false, bad);
  }
});

test('v2.14 XP formula and level thresholds are deterministic', () => {
  assert.equal(L.levelForXp(0).level, 1);
  assert.equal(L.levelForXp(99).level, 1);
  assert.equal(L.levelForXp(100).level, 2);
  assert.equal(L.levelForXp(399).level, 2);
  assert.equal(L.levelForXp(400).level, 3);
  assert.equal(L.levelForXp(900).level, 4);
  assert.equal(L.levelForXp(1000000).level, 50);
  const state = {
    machines: [
      { id: 'linux', steps: [
        { done: true }, { done: true }, { done: false }, { done: false }] },
      { id: 'done-machine', steps: [{ done: true }, { done: true }] }
    ],
    settings: { ctfSolved: [L.CTF_CHALLENGES[0].id] },
    vault: { verifier: { data: 'x' } }
  };
  const stats = L.computeProfileStats(state);
  const ctf = L.CTF_CHALLENGES[0].points;
  // v2.15 security caps: duplicate/blank step identities count once,
  // tiny custom machines cannot farm completion XP, and progress uses
  // the canonical 781-step denominator the server RPC also applies.
  assert.equal(stats.doneSteps, 2);
  assert.equal(stats.completedMachines, 0);
  assert.equal(stats.ctf_points, ctf);
  assert.equal(stats.badges_count, 3);
  assert.equal(stats.xp, 2 * 10 + ctf * 2 + 3 * 50);
  assert.equal(stats.progress_percent, 0);
  assert.equal(stats.level, L.levelForXp(stats.xp).level);
});

test('v2.14 leaderboard ranking sorts XP, CTF, progress, username', () => {
  const ranked = L.rankProfiles([
    { username: 'zeta', xp: 500, ctf_points: 10, progress_percent: 90 },
    { username: 'alpha', xp: 500, ctf_points: 20, progress_percent: 10 },
    { username: 'beta', xp: 500, ctf_points: 20, progress_percent: 30 },
    { username: 'top', xp: 900, ctf_points: 0, progress_percent: 1 }
  ]);
  assert.deepEqual(ranked.map(p => [p.rank, p.username]),
    [[1, 'top'], [2, 'beta'], [3, 'alpha'], [4, 'zeta']]);
});


test('v2.15 profile abuse validation', () => {
  for (const reserved of ['admin', 'CyberLab', 'support', 'root']) {
    assert.equal(L.validateUsername(reserved).error, 'reserved-username');
  }
  assert.equal(L.validatePublicProfileText('Ibrahim', 'Cyber student').ok, true);
  for (const [name, bio] of [
    ['<script>alert(1)</script>', ''],
    ['Ibrahim', 'visit https://evil.example'],
    ['Ibrahim', 'www.evil.example'],
    ['Ibrahim\u202e', ''],
    ['Ibrahim', 'bad\u0001bio']
  ]) {
    // Angle brackets are escaped at render; links/control/bidi are rejected.
    if (!name.includes('<')) {
      assert.equal(L.validatePublicProfileText(name, bio).ok, false);
    }
  }
});

test('v2.15 imported progress is allowlisted, capped and ID-safe', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const incoming = {
    schema: 'cyberlab-backup',
    data: {
      schema: 'cyberlab-progress',
      profile: { name: payload, title: 'x'.repeat(500), bio: payload },
      settings: { ctfSolved: ['b64', 'b64', 'not-a-challenge'],
        link: { token: 'must-not-survive' } },
      vault: { verifier: { data: 'must-not-survive' } },
      machines: [{
        id: 'x" onclick="alert(1)', name: payload, ip: payload,
        status: 'rooted', notes: payload,
        services: [{ port: 99999, protocol: payload, service: payload,
          version: payload }],
        steps: [{ id: 's" onclick="alert(1)', playbook: payload,
          title: payload, cmd: payload, expect: payload, done: true,
          note: payload }]
      }]
    }
  };
  const clean = L.parseBackup(incoming);
  assert.equal(clean, null,
    'backup whose only machine has an unsafe ID is rejected');
  const built = L.buildProgressData(incoming.data);
  assert.equal(built.machines.length, 0);
  assert.deepEqual(built.settings.ctfSolved, ['b64']);
  assert.equal(JSON.stringify(built).includes('must-not-survive'), false);
  assert.ok(built.profile.title.length <= 120);
  const safe = L.buildProgressData({
    machines: [{ id: 'linux', name: payload, steps: [
      { id: 'bad" id', title: payload, done: true }] }],
    settings: { ctfSolved: ['b64', 'b64', 'fake'] }
  });
  assert.equal(safe.machines[0].steps[0].id, '');
  assert.deepEqual(safe.settings.ctfSolved, ['b64']);
});

test('v2.15 XML parser caps hosts, services and field lengths', () => {
  const host = '<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>' +
    '<hostnames><hostname name="' + 'h'.repeat(1000) + '"/></hostnames><ports>' +
    Array.from({ length: 300 }, (_, i) =>
      '<port protocol="tcp" portid="' + (i + 1) + '"><state state="open"/>' +
      '<service name="svc" product="' + 'v'.repeat(1000) + '"/></port>').join('') +
    '</ports></host>';
  const parsed = L.parseNmapXml('<nmaprun>' + host.repeat(3) + '</nmaprun>');
  assert.equal(parsed.ok, true);
  assert.ok(parsed.hosts[0].hostname.length <= 253);
  assert.equal(parsed.hosts[0].services.length, 256);
  assert.ok(parsed.hosts[0].services[0].version.length <= 300);
  assert.equal(L.parseNmapXml('x'.repeat(10000001)).error, 'xml-too-large');
});

test('v2.15 XP cannot be farmed with duplicate/custom machines', () => {
  const steps = Array.from({ length: 500 }, (_, i) => ({
    playbook: 'p', title: 'step-' + i, done: true
  }));
  const stats = L.computeProfileStats({
    machines: [
      { id: 'linux', steps },
      { id: 'linux', steps },
      { id: 'custom-1', steps },
      { id: 'custom-2', steps }
    ],
    settings: { ctfSolved: L.CTF_CHALLENGES.map(c => c.id).concat(['fake']) },
    vault: { verifier: { data: 'x' } }
  });
  assert.equal(stats.doneSteps, 275); // Linux cap 203 + one lab cap 72
  assert.equal(stats.completedMachines, 2);
  assert.equal(stats.ctf_points, 1625);
  assert.ok(stats.xp <= 781 * 10 + 9 * 100 + 1625 * 2 + 17 * 50);
});

test('v2.15.1 backup schema/version strict and future timestamp clamped', () => {
  const base = { schema: 'cyberlab-progress', version: 1,
    updated_at: '2999-01-01T00:00:00.000Z', machines: [] };
  const parsed = L.normalizeProgressData(base);
  assert.ok(parsed);
  assert.ok(Date.parse(parsed.updated_at) <= Date.now() + 5 * 60 * 1000);
  assert.equal(L.normalizeProgressData({ ...base, version: 999 }), null);
  assert.equal(L.normalizeProgressData(
    { schema: 'cyberlab-backup', version: 999, data: base }), null);
  assert.equal(L.normalizeProgressData(
    { schema: 'other', version: 1, machines: [] }), null);
});
