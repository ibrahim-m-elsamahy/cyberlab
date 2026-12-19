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
