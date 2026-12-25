#!/usr/bin/env python3
# IRANCELL DNS SCANNER 2.4 — direct-network diagnostics for Termux
import argparse,base64,concurrent.futures,random,re,shutil,socket,ssl,statistics,struct,subprocess,sys,time,urllib.parse,urllib.request
SERVERS=[{'name': 'Shecan (شکن)', 'doh': 'https://free.shecan.ir/dns-query', 'ips': ['178.22.122.100', '185.51.200.2']}, {'name': 'Begzar (بگذر)', 'doh': 'https://dns.begzar.ir/dns-query', 'ips': []}, {'name': '403.online', 'doh': 'https://dns.403.online/dns-query', 'ips': ['10.202.10.10', '10.202.10.11']}, {'name': 'Radar Game', 'doh': 'https://dns.radar.game/dns-query', 'ips': ['10.202.10.10', '10.202.10.11']}, {'name': 'Electro', 'doh': 'https://dns.electrotm.org/dns-query', 'ips': ['78.157.42.100', '78.157.42.101']}, {'name': 'xStack', 'doh': 'https://rustdns.devefun.org/dns-query', 'ips': []}, {'name': 'Cloudflare (1.1.1.1)', 'doh': 'https://cloudflare-dns.com/dns-query', 'ips': ['1.1.1.1', '1.0.0.1']}, {'name': 'Cloudflare (Security)', 'doh': 'https://security.cloudflare-dns.com/dns-query', 'ips': ['1.1.1.2', '1.0.0.2']}, {'name': 'Cloudflare (Family)', 'doh': 'https://family.cloudflare-dns.com/dns-query', 'ips': ['1.1.1.3', '1.0.0.3']}, {'name': 'Google (8.8.8.8)', 'doh': 'https://dns.google/dns-query', 'ips': ['8.8.8.8', '8.8.4.4']}, {'name': 'Quad9 (Security)', 'doh': 'https://dns.quad9.net/dns-query', 'ips': ['9.9.9.9', '149.112.112.112']}, {'name': 'OpenDNS (Home)', 'doh': 'https://doh.opendns.com/dns-query', 'ips': ['208.67.222.222', '208.67.220.220']}, {'name': 'OpenDNS (Family)', 'doh': 'https://doh.familyshield.opendns.com/dns-query', 'ips': ['208.67.222.123', '208.67.220.123']}, {'name': 'Cisco Umbrella', 'doh': 'https://doh.umbrella.com/dns-query', 'ips': ['208.67.222.222', '208.67.220.220']}, {'name': 'Mozilla DNS', 'doh': 'https://mozilla.cloudflare-dns.com/dns-query', 'ips': ['104.16.248.249', '104.16.248.249']}, {'name': 'Mullvad DNS', 'doh': 'https://doh.mullvad.net/dns-query', 'ips': ['194.242.2.2', '194.242.2.3']}, {'name': 'Bitdefender DNS', 'doh': 'https://dns.bitdefender.net/dns-query', 'ips': []}, {'name': 'Yandex (Safe)', 'doh': 'https://safe.dot.dns.yandex.net/dns-query', 'ips': ['77.88.8.7', '77.88.8.3']}, {'name': 'AliDNS', 'doh': 'https://dns.alidns.com/dns-query', 'ips': ['223.5.5.5', '223.6.6.6']}, {'name': 'DNS.SB', 'doh': 'https://doh.dns.sb/dns-query', 'ips': ['185.222.222.222', '45.11.45.11']}, {'name': 'Wikimedia', 'doh': 'https://wikimedia-dns.org/dns-query', 'ips': ['185.71.138.138']}, {'name': 'SurfShark', 'doh': 'https://dns.surfsharkdns.com/dns-query', 'ips': ['162.252.172.57', '149.154.159.61']}, {'name': 'DNS4EU Unfiltered', 'doh': 'https://unfiltered.joindns4.eu/dns-query', 'ips': ['86.54.11.100', '86.54.11.200']}, {'name': 'DNS4EU Protective', 'doh': 'https://protective.joindns4.eu/dns-query', 'ips': ['86.54.11.1', '86.54.11.201']}, {'name': 'OpenBLD (Adaptive)', 'doh': 'https://ada.openbld.net/dns-query', 'ips': ['45.91.92.121']}, {'name': 'AdGuard (Default)', 'doh': 'https://dns.adguard-dns.com/dns-query', 'ips': ['94.140.14.14', '94.140.15.15']}, {'name': 'AdGuard (Unfiltered)', 'doh': 'https://unfiltered.adguard-dns.com/dns-query', 'ips': ['94.140.14.140', '94.140.14.141']}, {'name': 'NextDNS (Public)', 'doh': 'https://dns.nextdns.io', 'ips': ['45.90.28.236', '45.90.30.236']}, {'name': 'Control D (Free)', 'doh': 'https://freedns.controld.com/p0', 'ips': ['76.76.2.0', '76.76.10.0']}, {'name': 'RethinkDNS (Sky)', 'doh': 'https://sky.rethinkdns.com/', 'ips': []}, {'name': 'Alternate DNS', 'doh': 'https://dns.alternate-dns.com/dns-query', 'ips': ['76.76.19.19', '76.223.122.150']}, {'name': 'DNS-Low', 'doh': 'https://dnslow.me/dns-query', 'ips': ['194.36.144.87']}, {'name': 'Avast (Default)', 'doh': 'https://secure.avastdns.com/dns-query', 'ips': ['8.26.56.26', '8.20.247.20']}, {'name': 'ComSS', 'doh': 'https://dns.comss.one/dns-query', 'ips': ['95.217.205.213']}, {'name': 'Nord DNS', 'doh': 'https://dns1.nordvpn.com/dns-query', 'ips': ['103.86.96.100', '103.86.99.100']}, {'name': 'Kernel Error', 'doh': 'https://dns.kernel-error.de/dns-query', 'ips': ['5.45.109.212']}, {'name': 'DNS-53', 'doh': 'https://dns.dns-53.us/dns-query', 'ips': ['5.161.64.12']}, {'name': 'Smart Guard', 'doh': 'https://dns.smartguard.io/dns-query', 'ips': ['51.159.2.202']}, {'name': 'Uncensored DNS', 'doh': 'https://anycast.uncensoreddns.org/dns-query', 'ips': ['91.239.100.100']}, {'name': 'OpenNIC', 'doh': 'https://doh.opennic.org/dns-query', 'ips': []}]

# DNS2, DoH and IPv6 are display metadata; IPv6 is never probed.
IPV6 = {
 'Cloudflare (1.1.1.1)': ['2606:4700:4700::1111','2606:4700:4700::1001'],
 'Cloudflare (Security)': ['2606:4700:4700::1112','2606:4700:4700::1002'],
 'Cloudflare (Family)': ['2606:4700:4700::1113','2606:4700:4700::1003'],
 'Google (8.8.8.8)': ['2001:4860:4860::8888','2001:4860:4860::8844'],
 'AliDNS': ['2400:3200::1','2400:3200:baba::1'],
 'Quad9 (Security)': ['2620:fe::fe','2620:fe::9'],
 'AdGuard (Default)': ['2a10:50c0::ad1:ff','2a10:50c0::ad2:ff'],
 'AdGuard (Unfiltered)': ['2a10:50c0::1:ff','2a10:50c0::2:ff'],
 'DNS4EU Protective': ['2a13:1001::86:54:11:1','2a13:1001::86:54:11:201'],
}
for _server in SERVERS:
 _server['ipv6'] = IPV6.get(_server['name'], [])

DOMAINS=('example.com','cloudflare.com','wikipedia.org')
R=3; TIMEOUT=3.5
RESET='\033[0m'; B='\033[1m'; DIM='\033[2m'; RED='\033[91m'; GREEN='\033[92m'; YELLOW='\033[93m'; CYAN='\033[96m'; MAGENTA='\033[95m'; WHITE='\033[97m'
def C(x,k): return k+str(x)+RESET if sys.stdout.isatty() else str(x)
def banner():
 print('\n'+C('  ╔══════════════════════════════════════════════════════╗',CYAN)); print(C('  ║               IRANCELL DNS SCANNER 2.4              ║',CYAN+B)); print(C('  ║            DIRECT NETWORK • LIVE TEST               ║',CYAN)); print(C('  ╚══════════════════════════════════════════════════════╝',CYAN))
def query(name):
 q=random.randrange(65536); labels=b''.join(bytes([len(x)])+x.encode() for x in name.split('.')); return q,struct.pack('!HHHHHH',q,0x0100,1,0,0,0)+labels+b'\0'+struct.pack('!HH',1,1)
def valid(p,q):
 if len(p)<12:return False
 i,f,qd,an,ns,ar=struct.unpack('!HHHHHH',p[:12]); return i==q and bool(f&0x8000) and (f&15)==0 and an>0
def exact(s,n):
 b=b''
 while len(b)<n:
  x=s.recv(n-len(b))
  if not x: raise OSError('closed')
  b+=x
 return b
def dns(ip,proto,domain,timeout):
 q,w=query(domain); fam=socket.AF_INET6 if ':' in ip else socket.AF_INET; t=time.perf_counter(); s=socket.socket(fam,socket.SOCK_DGRAM if proto=='UDP' else socket.SOCK_STREAM)
 try:
  s.settimeout(timeout)
  if proto=='UDP': s.sendto(w,(ip,53)); p,_=s.recvfrom(4096)
  else:
   s.connect((ip,53)); s.sendall(struct.pack('!H',len(w))+w); n=struct.unpack('!H',exact(s,2))[0]; p=exact(s,n)
 finally:s.close()
 if not valid(p,q): raise ValueError('invalid answer')
 return (time.perf_counter()-t)*1000
def doh(url,domain,timeout):
 q,w=query(domain); token=base64.urlsafe_b64encode(w).rstrip(b'=').decode(); u=url+('&' if '?' in url else '?')+urllib.parse.urlencode({'dns':token}); req=urllib.request.Request(u,headers={'Accept':'application/dns-message','User-Agent':'IrancellDNSScanner/2.0'}); t=time.perf_counter()
 with urllib.request.urlopen(req,timeout=timeout) as r:
  if r.status!=200 or 'application/dns-message' not in r.headers.get('Content-Type','').lower(): raise ValueError('not DNS wire format')
  p=r.read(4096)
 if not valid(p,q): raise ValueError('invalid answer')
 return (time.perf_counter()-t)*1000
def dot(host,domain,timeout):
 q,w=query(domain); t=time.perf_counter(); raw=socket.create_connection((host,853),timeout=timeout); ctx=ssl.create_default_context()
 with ctx.wrap_socket(raw,server_hostname=host) as s:
  s.settimeout(timeout); s.sendall(struct.pack('!H',len(w))+w); n=struct.unpack('!H',exact(s,2))[0]; p=exact(s,n)
 if not valid(p,q):raise ValueError('invalid DoT answer')
 return (time.perf_counter()-t)*1000
DOT={
 'Cloudflare':'cloudflare-dns.com',
 'Cloudflare (1.1.1.1)':'cloudflare-dns.com',
 'Cloudflare (Security)':'security.cloudflare-dns.com',
 'Cloudflare (Family)':'family.cloudflare-dns.com',
 'Google (8.8.8.8)':'dns.google',
 'Quad9 (Security)':'dns.quad9.net',
 'AdGuard (Default)':'dns.adguard-dns.com',
 'AdGuard (Unfiltered)':'unfiltered.adguard-dns.com',
}
for x in SERVERS:
 if x['name'] in DOT:x['dot_host']=DOT[x['name']]
def rounds(fn,args,timeout):
 vals=[]
 for i in range(R):
  try: vals.append(fn(*args,DOMAINS[i],timeout))
  except Exception: pass
 return {'ok':len(vals),'tries':R,'rate':100*len(vals)/R,'ms':statistics.median(vals) if vals else None}
def test_server(server,mode,timeout):
 # DNS1 IPv4 is the candidate being measured. DNS2, DoH URL and IPv6
 # are provider metadata unless the user explicitly selects a DoH mode.
 tests={}
 ips=server.get('ips',[])
 tests['DNS1 IPv4']=rounds(dns,(ips[0],'UDP'),timeout) if ips else {
  'ok':0,'tries':R,'rate':0,'ms':None}
 # Preserve selected transport diagnostics without making them
 # prerequisites for accepting or ranking DNS1.
 if ips and mode in ('MIXED','TCP'):
  tests['TCP']=rounds(dns,(ips[0],'TCP'),timeout)
 if mode in ('MIXED','DOT') and server.get('dot_host'):
  tests['DoT']=rounds(dot,(server['dot_host'],),timeout)
 if mode in ('MIXED','DOH') and server.get('doh'):
  tests['DoH']=rounds(doh,(server['doh'],),timeout)
 return {'server':server,'tests':tests}

def required_passed(result):
 # DNS1 IPv4 alone determines eligibility. 2/3 valid answers tolerate
 # one transient timeout while rejecting a resolver that barely responds.
 test=result.get('tests',{}).get('DNS1 IPv4',{})
 ips=result.get('server',{}).get('ips',[])
 if not ips or test.get('ok',0)<2:
  return False
 try:
  import ipaddress
  return ipaddress.ip_address(ips[0]).version==4
 except ValueError:
  return False

def system_dns():
 out=[]
 def add(value):
  value=value.strip().strip("[] ,;")
  if not value or value in ("0.0.0.0","::","127.0.0.1"): return
  try:
   import ipaddress
   value=str(ipaddress.ip_address(value))
  except ValueError: return
  if value not in out: out.append(value)
 # Android properties (works on many Android/Termux versions).
 for key in ("net.dns1","net.dns2","net.dns3","net.dns4"):
  try:
   x=subprocess.check_output(["getprop",key],text=True,stderr=subprocess.DEVNULL,timeout=2).strip()
   add(x)
  except Exception: pass
 # Android ConnectivityService output exposes LinkProperties DNS servers
 # on builds where net.dns* properties are empty.
 try:
  raw=subprocess.check_output(["dumpsys","connectivity"],text=True,stderr=subprocess.DEVNULL,timeout=4)
  for line in raw.splitlines():
   if "DnsAddresses" in line or "DnsServer" in line or "dnsServers" in line:
    for token in re.findall(r"(?<![0-9A-Fa-f:])(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?<![A-Za-z0-9])[0-9A-Fa-f:]{3,}(?![A-Za-z0-9])",line):
     add(token)
 except Exception: pass
 # Termux/Linux resolver fallback.
 try:
  with open("/etc/resolv.conf",encoding="utf-8",errors="ignore") as f:
   for line in f:
    parts=line.split()
    if len(parts)>=2 and parts[0]=="nameserver": add(parts[1])
 except Exception: pass
 return out
def copy_text(txt):
 cmd=shutil.which('termux-clipboard-set')
 if not cmd:print(C('  CLIPBOARD ERROR • INSTALL TERMUX:API',YELLOW));return False
 try:
  p=subprocess.run([cmd],input=txt,text=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
  if p.returncode==0:print(C('  TOP 3 COPIED TO CLIPBOARD',GREEN+B));return True
 except Exception:pass
 print(C('  CLIPBOARD COPY FAILED',RED));return False
def address_lines(ips,ipv6):
 return '\n'.join([
  '   IPv4 DNS1: '+(ips[0] if len(ips)>0 else 'N/A'),
  '   IPv4 DNS2: '+(ips[1] if len(ips)>1 else 'N/A'),
  '   IPv6 DNS1: '+(ipv6[0] if len(ipv6)>0 else 'N/A'),
  '   IPv6 DNS2: '+(ipv6[1] if len(ipv6)>1 else 'N/A')])
def format_result(r,rank):
 s=r['server']
 ips=s.get('ips',[])
 ipv6=s.get('ipv6',[])
 if not s.get('doh') and ips and ':' in ips[0]:
  ipv6=ipv6+[ips[0]]
  ips=[]
 lines=[f'{rank}. {s["name"]}',address_lines(ips,ipv6), '   DoH : '+s.get('doh','N/A')]
 for p,x in r['tests'].items():
  lines.append(f'   {p}: {x["ok"]}/{x["tries"]} • {x["rate"]:.0f}% • '+(f'{x["ms"]:.1f} ms' if x['ms'] is not None else 'N/A'))
 return '\n'.join(lines)

def menu():
 opts=[('1','MIXED SCAN','All supported DNS methods'),('2','UDP DNS','Classic DNS • Port 53'),('3','TCP DNS','Classic DNS • Port 53'),('4','DNS over TLS','Verified TLS • TCP 853'),('5','DNS over HTTPS','DoH • HTTPS 443'),('6','DNS over QUIC','DoQ • engine unavailable'),('7','DNS over HTTP/3','DoH3 • engine unavailable'),('8','IRAN / ISP DNS','Android resolver discovery')]
 print('\n'+C('  SELECT SCAN MODE',B+WHITE))
 for n,t,d in opts:print(f'  {C(n,GREEN)}  {C(t,CYAN+B):<28} {C(d,DIM)}')
 while True:
  v=input(C('\n  MODE > ',MAGENTA)).strip()
  if v in [x[0] for x in opts]:return v
  print(C('  INVALID OPTION',RED))
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--timeout',type=float,default=TIMEOUT);args=ap.parse_args(); timeout=max(1,min(args.timeout,15)); banner(); choice=menu(); mode={'1':'MIXED','2':'UDP','3':'TCP','4':'DOT','5':'DOH','6':'DOQ','7':'DOH3','8':'ISP'}[choice]
 if mode in ('DOQ','DOH3'):
  print(C('  NOT AVAILABLE • NO TEST ENGINE INSTALLED',YELLOW));return
 sysdns=system_dns()
 if mode=='ISP':
  targets=[{'name':'Android System DNS','ips':[x],'doh':''} for x in sysdns]
  jobs=[('isp',x) for x in targets]
  if not jobs:print(C('  NO SYSTEM DNS FOUND',YELLOW));return
 else:jobs=[('server',x) for x in SERVERS]
 print(C(f'\n  SCANNING {len(jobs)} TARGETS • {R} ROUNDS',CYAN+B))
 results=[];start=time.time()
 def work(job):
  kind,obj=job
  if kind=='isp':
   t={p:rounds(dns,(obj['ips'][0],p),timeout) for p in ('UDP','TCP')}
   return {'server':obj,'tests':t}
  return test_server(obj,mode,timeout)
 with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
  future_jobs={ex.submit(work,j):j for j in jobs}
  for i,f in enumerate(concurrent.futures.as_completed(future_jobs),1):
   job_kind,_obj=future_jobs[f]
   try:
    r=f.result()
    if job_kind=='isp':
     if any(v['ok']>0 for v in r['tests'].values()):results.append(r)
    elif required_passed(r):
     results.append(r)
   except Exception:
    # A single failed endpoint must not abort the remaining scan.
    pass
   print(f'\\r  PROGRESS {i}/{len(jobs)} • VERIFIED {len(results)}',end='',flush=True)
 print();
 def rank(r):
  # Reliability of DNS1 first; median response time breaks ties.
  if 'DNS1 IPv4' in r['tests']:
   v=r['tests']['DNS1 IPv4']
   return (-v['rate'],v['ms'] if v['ms'] is not None else float('inf'))
  ts=[v for v in r['tests'].values() if v['ok']>0]
  ms=[v['ms'] for v in ts if v['ms'] is not None]
  return (-max((v['rate'] for v in ts),default=0),min(ms) if ms else float('inf'))

 results.sort(key=rank); shown=results[:10]
 print('\n'+C('  ━━━━━━━━━━━━━ VERIFIED RESULTS ━━━━━━━━━━━━━',CYAN+B))
 if not shown:print(C('  NO VERIFIED DNS ANSWERS',YELLOW))
 for i,r in enumerate(shown,1):print('\n'+format_result(r,i))
 top=results[:3]
 print('\n'+C('  ━━━━━━━━━━━━━ TOP 3 DNS ━━━━━━━━━━━━━',YELLOW+B))
 if not top:print(C('  NO DNS TO COPY',YELLOW));return
 for i,r in enumerate(top,1):print('\n'+format_result(r,i))
 print('\n'+C('  COPYING TOP 3...',MAGENTA+B))
 copy_text('\n\n'.join(format_result(r,i) for i,r in enumerate(top,1)))
 print(C(f'  COMPLETE • {len(results)} VERIFIED • {time.time()-start:.1f}s',GREEN+B))
if __name__=='__main__':
 try:main()
 except KeyboardInterrupt:print('\n'+C('  CANCELLED',YELLOW))

