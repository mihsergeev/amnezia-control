"""Bounded, isolated transport measurements; never install or adopt a cascade."""

import asyncio
import ipaddress
import json
import math
import secrets
import shlex
import uuid
from collections.abc import Callable

from app import cascade, cascade_awg, cascade_endpoints, deploy, registry_pull

PAYLOAD_BYTES = 20 * 1024 * 1024
AWG_CONNECTIVITY_BYTES = 32 * 1024
LEASE_SECONDS = 100
PREPARE_SECONDS = 180
LABEL = "org.amnezia.control.probe"
AWG_PROBE_IMAGE = f"acontrol-cascade-probe-awg3:{deploy.AWG3_GO_TAG}-{deploy.AWG3_TOOLS_TAG}"
LOCAL_IMAGE_MISSING = "local_image_missing"


class PrerequisiteError(Exception):
    pass


CLEANUP_ERROR = "Не удалось подтвердить очистку временных ресурсов"


class CleanupError(Exception):
    pass


class WorkerEOF(RuntimeError):
    pass


REASONS = {
    "lease already exists": "Временный ресурс проверки уже занят",
    "resource operation failed": "Не удалось подготовить временный ресурс проверки",
    "resource operation timed out": "Превышено время подготовки временного ресурса",
    "temporary interface name is occupied": "Имя временного интерфейса занято",
    LOCAL_IMAGE_MISSING: "На сервере нет нужного локального образа",
    "temporary container name is occupied": "Имя временного контейнера занято",
    "temporary subnet overlaps an existing interface": "Временная подсеть пересекается с сетью сервера",
    "temporary subnet overlaps an existing route": "Временная подсеть пересекается с маршрутом сервера",
    "no source route to peer": "На сервере нет маршрута до соседа",
    "an existing unkeyed GRE tunnel already uses this peer": "Между серверами уже существует GRE-туннель",
    "temporary XRay failed to start": "Временный XRay не запустился",
    "temporary XRay listener not ready": "Временный XRay не открыл порт",
    "probe stopped or transfer failed": "Проверка остановлена или передача прервалась",
    "missing docker": "На сервере нет Docker",
    "missing ip": "На сервере нет утилиты ip",
    "missing iptables": "На сервере нет утилиты iptables",
    "missing ip6tables": "На сервере нет утилиты ip6tables",
    "missing ss": "На сервере нет утилиты ss",
}

IMAGE_SELECTION = r'''
class Unavailable(Exception): pass

def local_image(images, xray_version, command, check_legacy_xray):
    for candidate in images:
        inspected=command(['docker','image','inspect',candidate])
        if inspected.returncode:
            if inspected.returncode==124:
                raise Unavailable('resource operation timed out')
            if b'No such image' in inspected.stderr or b'No such object' in inspected.stderr:
                continue
            raise Unavailable('resource operation failed')
        selected=json.loads(inspected.stdout)[0]['Id']
        if candidate=='amnezia-xray':
            version=check_legacy_xray(selected)
            if version.returncode==124:
                raise Unavailable('resource operation timed out')
            if version.returncode or ('Xray '+xray_version+' ').encode() not in version.stdout:
                continue
            return selected, '/usr/bin/xray'
        return selected, None
    return None, None
'''

# The worker and its detached watchdog share only a private, random lease.
# Configuration/keys travel through SSH stdin, never argv or command output.
WORKER = r'''
import hashlib,ipaddress,json,os,shutil,signal,socket,subprocess,sys,time
from pathlib import Path
''' + IMAGE_SELECTION + r'''

class WorkerStopped(BaseException): pass
class PeerEOF(OSError): pass
TRANSFER_WINDOW_NS = 15_000_000_000

def socket_outcome(exc):
    # Before Python 3.10 socket.timeout is not a TimeoutError (Ubuntu 20.04, Debian 11)
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(exc, PeerEOF):
        return 'eof'
    return 'unknown'

def emit(**value): print(json.dumps(value),flush=True)
def command(args,required=True):
    try: p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,env={**os.environ,'LC_ALL':'C'})
    except (subprocess.TimeoutExpired,OSError):
        if required: raise Unavailable('resource operation timed out')
        return subprocess.CompletedProcess(args,124,b'',b'')
    if required and p.returncode: raise Unavailable('resource operation failed')
    return p
def output(args): return command(args).stdout.decode().strip()
def exact(sock,size):
    result=b''
    while len(result)<size:
        part=sock.recv(size-len(result))
        if not part: raise PeerEOF()
        result+=part
    return result
def gre_key(value):
    try:
        return int(value) if isinstance(value,int) or str(value).isdigit() else int(ipaddress.IPv4Address(value))
    except (ValueError,TypeError): return -1
def bind_receiver(config,port):
    config['routing']['rules'][0]['port']=str(port)
    config['outbounds'][1]['settings']['finalRules'][0]['port']=str(port)
def now_ns():  # Python 3.6 has no monotonic_ns
    return time.monotonic_ns() if hasattr(time,'monotonic_ns') else int(time.monotonic()*1e9)

def receive(listener,token,total):
    stage='accept'; outcome='ok'; count=0; elapsed=None
    try:
        listener.settimeout(25)
        conn,_=listener.accept()
        with conn:
            stage='handshake'
            conn.settimeout(15)
            if exact(conn,len(token))!=token: raise OSError('invalid measurement token')
            conn.sendall(b'READY')
            stage='receive'
            begin=now_ns(); digest=hashlib.sha256()
            interrupted=False
            try:
                while count<total:
                    if now_ns()-begin>=TRANSFER_WINDOW_NS:
                        outcome='transfer_window_elapsed'
                        break
                    part=conn.recv(min(262144,total-count))
                    if not part: raise PeerEOF()
                    count+=len(part)
                    digest.update(part)
            except (OSError, WorkerStopped) as exc:
                interrupted = isinstance(exc, WorkerStopped)
                outcome = socket_outcome(exc)
            elapsed=(now_ns()-begin)/1e9
            if not interrupted:
                # A failed acknowledgement must preserve the bytes read on exit.
                try:
                    acknowledgement = {'bytes': count, 'receiver_secs': elapsed, 'sha256': digest.hexdigest()}
                    conn.sendall(json.dumps(acknowledgement).encode() + b'\n')
                except (OSError, WorkerStopped) as exc:
                    if outcome == 'ok':
                        stage = 'acknowledgement'
                        outcome = socket_outcome(exc)
    except (OSError, WorkerStopped) as exc:
        outcome = socket_outcome(exc)
    return {'bytes':count,'receiver_secs':elapsed,'stage':stage,'outcome':outcome}

def send(host,port,token,total,interface=None,own=None):
    count=0; start=None; digest=hashlib.sha256(); matched=False; connected=False
    received=None; receiver_secs=None; stage='connect'; outcome='ok'
    try:
        with socket.socket() as conn:
            conn.settimeout(8)
            if interface:
                conn.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,interface.encode()+b'\0')
                conn.bind((own,0))
            conn.connect((host,port))
            connected=True
            stage='handshake'
            conn.settimeout(15)
            conn.sendall(token)
            if exact(conn,5)!=b'READY': raise OSError('receiver not ready')
            block=os.urandom(65536)
            stage='send'
            start=now_ns()
            while count<total:
                if now_ns()-start>=TRANSFER_WINDOW_NS:
                    outcome='transfer_window_elapsed'
                    break
                part=block[:min(len(block),total-count)]
                size=conn.send(part)
                if not size: raise OSError('short send')
                count+=size; digest.update(part[:size])
            conn.shutdown(socket.SHUT_WR)
            if outcome=='ok': stage='acknowledgement'
            data=b''
            while b'\n' not in data and len(data)<2048:
                part=conn.recv(2048-len(data))
                if not part: raise PeerEOF()
                data+=part
            if b'\n' not in data: raise ValueError('invalid acknowledgement')
            record=json.loads(data)
            size=record['bytes']; checksum=record['sha256']
            if type(size) is not int or not 0<=size<=total:
                raise ValueError('invalid byte count')
            if not isinstance(checksum,str) or len(checksum)!=64 or any(c not in '0123456789abcdef' for c in checksum):
                raise ValueError('invalid acknowledgement checksum')
            received=size
            receiver_secs=record.get('receiver_secs')
            matched=checksum==digest.hexdigest()
            if received==count==total and not matched:
                outcome='integrity_mismatch'
    except (OSError,ValueError,KeyError,TypeError,WorkerStopped) as exc:
        if outcome == 'ok':
            outcome = socket_outcome(exc)
    return {'bytes':received,'sent':count,'secs':(now_ns()-start)/1e9 if start is not None else None,
            'receiver_secs':receiver_secs,'digest_matches':matched,'connected':connected,'stage':stage,'outcome':outcome}

def main():
    os.umask(0o077)
    cfg=json.loads(sys.stdin.readline())
    version=cfg.get('address_family',4)
    gre_kind='ip6gre' if version==6 else 'gre'
    tag=cfg['tag']; iface=cfg['interface']; name=cfg['container']
    label='org.amnezia.control.probe'
    directory=Path('/run')/('acontrol-probe-'+tag)
    if directory.exists(): raise Unavailable('lease already exists')
    directory.mkdir(mode=0o700)
    rules=[]; firewalld_rules=[]; interface_created=False; container_attempted=False; container_launch_uncertain=False
    def save_owner(record):
        temporary=directory/'link-owner.json.tmp'
        with temporary.open('x',encoding='utf-8') as stream:
            json.dump(record,stream)
        temporary.chmod(0o600)
        temporary.replace(directory/'link-owner.json')
    def rule(parts,target='ACCEPT'):
        spec=['INPUT',*parts,'-m','comment','--comment',tag,'-j',target]
        rules.append(spec)
        command([firewall(spec),'-w','3','-I',*spec])
    def open_firewalld(source,service):
        # firewalld rejects in a table of its own, an iptables ACCEPT does not help.
        # A runtime rule with a timeout goes away even if this worker is killed.
        if not shutil.which('firewall-cmd') or command(['firewall-cmd','--state'],False).returncode: return
        family='ipv6' if ':' in source else 'ipv4'
        text='rule family='+family+' source address='+source+' '+service+' accept'
        if command(['firewall-cmd','--timeout='+str(cfg['lease']),'--add-rich-rule='+text],False).returncode==0:
            firewalld_rules.append(text)
    def firewall(spec):
        return 'ip6tables' if version==6 and cfg['peer_source'] in spec else 'iptables'
    def launch_container(args,required=True):
        nonlocal container_attempted,container_launch_uncertain
        container_attempted=True
        container_launch_uncertain=True
        item=command(args,False)
        container_launch_uncertain=item.returncode==124
        if required and item.returncode:
            raise Unavailable('resource operation timed out' if container_launch_uncertain else 'resource operation failed')
        return item
    def remove(check,delete,missing,owned):
        item=command(check,False)
        if missing(item): return True
        if item.returncode or not owned(item): return False
        return command(delete,False).returncode==0 or missing(command(check,False))
    def cleanup():
        good=True
        if container_attempted:
            def container_owned(item):
                try:
                    return json.loads(item.stdout)[0]['Config']['Labels'].get(label)==tag
                except (ValueError,KeyError,TypeError,AttributeError,IndexError): return False
            def container_missing(item):
                return item.returncode==1 and any(item.stderr.strip().lower().endswith(
                    (prefix+name).encode()) for prefix in ('no such object: ','no such container: '))
            good=remove(['docker','container','inspect',name],['docker','rm','-f',name],container_missing,container_owned)
        if interface_created:
            def interface_owned(item):
                try:
                    link=json.loads(item.stdout)[0]
                    alias=link.get('ifalias','')
                    owned=alias==tag
                    # GRE creation can ignore an inline alias. A random GRE key
                    # is part of the atomic kernel creation and proves this
                    # lease's ownership even if set-alias is interrupted.
                    owner_path=directory/'link-owner.json'
                    if not owned and not alias and cfg['transport']=='gre' and owner_path.is_file() and not owner_path.is_symlink():
                        record=json.loads(owner_path.read_text())
                        info=link.get('linkinfo',{})
                        data=info.get('info_data',{})
                        owned=(info.get('info_kind')==gre_kind and data.get('local')==record['local']
                            and data.get('remote')==cfg['peer_ip']
                            and gre_key(data.get('ikey'))==cfg['gre_key']
                            and gre_key(data.get('okey'))==cfg['gre_key']
                            and (not record.get('ifindex') or record['ifindex']==link.get('ifindex')))
                    return owned
                except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError): return False
            def interface_missing(item):
                return item.returncode==1 and item.stderr.strip()==('Device "'+iface+'" does not exist.').encode()
            good=remove(['ip','-j','-d','link','show','dev',iface],['ip','link','del',iface],
                interface_missing,interface_owned) and good
        def rule_missing(item):
            return item.returncode==1 and item.stderr.strip().endswith(
                b'Bad rule (does a matching rule exist in that chain?).')
        for spec in reversed(rules):
            good=remove([firewall(spec),'-w','3','-C',*spec],[firewall(spec),'-w','3','-D',*spec],
                rule_missing,lambda item: True) and good
        for text in firewalld_rules:
            command(['firewall-cmd','--remove-rich-rule='+text],False)
        # An interrupted Docker client may leave a pending daemon operation.
        # Keep the lease for a later recheck even if no container exists yet.
        if not good or container_launch_uncertain: return False
        # Never recursively remove an arbitrary path, symlink, or extra file.
        try:
            for path in directory.iterdir():
                if path.name not in ('link.conf','config.json','link-owner.json','link-owner.json.tmp') or not path.is_file() or path.is_symlink():
                    good=False; continue
                try: path.unlink()
                except FileNotFoundError: pass
            directory.rmdir()
        except FileNotFoundError: pass
        except OSError: good=False
        return good
    # Fork before the first mutation. If the panel, SSH channel, or worker dies,
    # the independent child still removes only this random lease's resources.
    watchdog=os.fork()
    if watchdog==0:
        signal.signal(signal.SIGTERM,signal.SIG_DFL)
        os.setsid()
        fd=os.open(os.devnull,os.O_RDWR)
        for number in (0,1,2): os.dup2(fd,number)
        time.sleep(cfg['lease'])
        # Mutated ownership lists live in the parent: reconstruct the exact
        # possible resources, always checking labels/aliases before removal.
        container_attempted=cfg['transport']!='gre'; interface_created=cfg['transport']!='vless'
        rules[:]=cfg['cleanup_rules']
        try: cleanup()
        finally: os._exit(0)
    def interrupted(*args): raise WorkerStopped()
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGALRM,interrupted)
    signal.alarm(cfg['lease']-10)
    listener=None
    try:
        transport=cfg['transport']; role=cfg['role']
        for tool in ('ip','iptables')+(('ip6tables',) if version==6 else ())+(() if transport=='gre' else ('docker',))+(('ss',) if transport=='vless' else ()):
            if not shutil.which(tool): raise Unavailable('missing '+tool)
        if command(['ip','link','show','dev',iface],False).returncode==0:
            raise Unavailable('temporary interface name is occupied')
        if transport!='gre':
            if command(['docker','container','inspect',name],False).returncode==0:
                raise Unavailable('temporary container name is occupied')
            def check_legacy_xray(selected):
                return launch_container(['docker','run','--rm','--pull=never','--name',name,
                    '--label',label+'='+tag,'--network','none',
                    '--read-only','--cap-drop','ALL','--entrypoint','/usr/bin/xray',selected,'version'],False)
            image,executable=local_image(cfg['images'],cfg['xray_version'],
                lambda args: command(args,False),check_legacy_xray)
            if not image:
                raise Unavailable('local_image_missing')
        own=cfg['inner']; peer=cfg['peer_inner']
        if transport!='vless':
            network=ipaddress.ip_network(cfg['network'])
            for item in json.loads(output(['ip','-j','-4','address','show'])):
                for address in item.get('addr_info',[]):
                    if network.overlaps(ipaddress.ip_network(address['local']+'/'+str(address['prefixlen']),strict=False)):
                        raise Unavailable('temporary subnet overlaps an existing interface')
            routes=json.loads(output(['ip','-j','-4','route','show','table','all']))
            for route in routes:
                destination=route.get('dst','default')
                if destination!='default' and network.overlaps(ipaddress.ip_network(destination,strict=False)):
                    raise Unavailable('temporary subnet overlaps an existing route')
        if transport=='gre':
            local=json.loads(output(['ip','-j','-'+str(version),'route','get',cfg['peer_ip']]))[0].get('prefsrc')
            if not local: raise Unavailable('no source route to peer')
            for existing in json.loads(output(['ip','-j','-d','link','show','type',gre_kind])):
                data=existing.get('linkinfo',{}).get('info_data',{})
                if data.get('remote')==cfg['peer_ip'] and data.get('local')==local and gre_key(data.get('ikey',0))==0:
                    raise Unavailable('an existing unkeyed GRE tunnel already uses this peer')
            record={'local':local,'remote':cfg['peer_ip'],'key':cfg['gre_key']}
            save_owner(record)
            interface_created=True
            command(['ip','link','add',iface,'type',gre_kind,'local',local,'remote',cfg['peer_ip'],
                'key',str(cfg['gre_key'])]+(['hoplimit','64','encaplimit','none'] if version==6 else ['ttl','64']))
            record['ifindex']=json.loads(output(['ip','-j','link','show','dev',iface]))[0]['ifindex']
            save_owner(record)
            command(['ip','link','set','dev',iface,'alias',tag])
            rule(['-p','gre','-s',cfg['peer_source']])
            open_firewalld(cfg['peer_source'],'protocol value=gre')
        if transport=='awg':
            path=directory/'link.conf'; path.write_text(cfg['awg_config']); path.chmod(0o600)
            interface_created=True
            launch_container(['docker','run','--pull=never','-d','--name',name,'--label',label+'='+tag,
                '--network','host','--cap-drop','ALL','--cap-add','NET_ADMIN','--cap-add','NET_BIND_SERVICE','--device','/dev/net/tun',
                '--read-only','--tmpfs','/run','--tmpfs','/tmp','--security-opt','no-new-privileges:true',
                '-v',str(directory)+':/probe:ro','--entrypoint','/usr/bin/amneziawg-go',image,'-f',iface])
            for attempt in range(30):
                if command(['ip','link','show',iface],False).returncode==0: break
                time.sleep(0.1)
            command(['ip','link','set','dev',iface,'alias',tag])
            command(['docker','exec',name,'awg','setconf',iface,'/probe/link.conf'])
            rule(['-p','udp','-s',cfg['peer_source'],'--dport',str(cfg['port'])])
            rule(['-p','udp','!','-s',cfg['peer_source'],'--dport',str(cfg['port'])],'DROP')
            open_firewalld(cfg['peer_source'],'port port='+str(cfg['port'])+' protocol=udp')
        if transport!='vless':
            command(['ip','address','add',own+'/32','dev',iface])
            command(['ip','link','set',iface,'mtu',str(1280 if transport=='awg' else 1452 if version==6 else 1472),'up'])
            command(['ip','route','add',peer+'/32','dev',iface,'src',own])
            command(['sysctl','-qw','net.ipv4.conf.'+iface+'.rp_filter=2'])
            rule(['-i',iface,'-s',peer+'/32','-d',own+'/32','-p','tcp'])
            open_firewalld(peer,'port port=1-65535 protocol=tcp')
        if role=='exit':
            listener=socket.socket(); listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1' if transport=='vless' else own,0)); listener.listen(1)
            receiver_port=listener.getsockname()[1]
        else: receiver_port=cfg['receiver_port']
        if transport=='vless':
            config=cfg['xray_config']
            if role=='exit':
                bind_receiver(config,receiver_port)
                rule(['-p','tcp','-s',cfg['peer_source'],'--dport',str(cfg['port'])])
                rule(['-p','tcp','!','-s',cfg['peer_source'],'--dport',str(cfg['port'])],'DROP')
                open_firewalld(cfg['peer_source'],'port port='+str(cfg['port'])+' protocol=tcp')
            else:
                config['inbounds'][0]['settings']['port']=receiver_port
            path=directory/'config.json'; path.write_text(json.dumps(config)); path.chmod(0o600)
            launch=['docker','run','--pull=never','-d','--name',name,'--label',label+'='+tag,
                '--network','host','--user','0:0','--read-only','--cap-drop','ALL','--cap-add','NET_BIND_SERVICE',
                '--security-opt','no-new-privileges:true','-e','GODEBUG=multipathtcp=0',
                '-v',str(directory)+':/usr/local/etc/xray:ro']
            if executable: launch+=['--entrypoint',executable]
            launch+=[image]
            if executable: launch+=['run','-c','/usr/local/etc/xray/config.json']
            launch_container(launch)
            listen_port=cfg['port']
            for attempt in range(40):
                if command(['docker','inspect','-f','{{.State.Running}}',name]).stdout.strip()!=b'true':
                    raise Unavailable('temporary XRay failed to start')
                # Inspect the listener without opening a connection: a readiness
                # connection would consume the single authenticated receiver.
                if output(['ss','-lntH','sport = :'+str(listen_port)]): break
                time.sleep(0.1)
            else: raise Unavailable('temporary XRay listener not ready')
        prerequisite=None
        if transport=='vless' and role=='entry':
            try:
                with socket.create_connection((cfg['peer_ip'],cfg['peer_port']),timeout=5): pass
                prerequisite={'ok':True,'error':''}
            except OSError: prerequisite={'ok':False,'error':'TCP connection to the Reality listener failed'}
        emit(event='ready',receiver_port=receiver_port,prerequisite_tcp=prerequisite)
        # Preparation of the other node must not consume the receiver's
        # accept deadline. Both sides start only after the panel releases them.
        if sys.stdin.readline().strip()!='go': raise TimeoutError()
        if role=='entry':
            host='127.0.0.1' if transport=='vless' else peer
            port=cfg['port'] if transport=='vless' else receiver_port
            result=send(host,port,cfg['token'].encode(),cfg['total'],iface if transport!='vless' else None,own)
        else: result=receive(listener,cfg['token'].encode(),cfg['total'])
        emit(event='result',**result)
        sys.stdin.readline()
    except Unavailable as exc: emit(event='unavailable',error=str(exc))
    except BaseException:
        emit(event='failed',error='probe stopped or transfer failed')
    finally:
        signal.alarm(0)
        emit(event='cleaning')
        if listener: listener.close()
        try: good=cleanup()
        except Exception: good=False
        emit(event='cleanup',ok=good)
        if good:
            try: os.kill(watchdog,signal.SIGTERM)
            except ProcessLookupError: pass
            os.waitpid(watchdog,0)
        # A failed explicit cleanup leaves the watchdog alive for one retry.
if __name__=='__main__': main()
'''

# SSH keeps stdin open while preparation is wanted. EOF also reaches the
# worker when the panel dies, so no detached build waits on an absent caller.
PREPARE_WORKER = r'''
import fcntl,json,os,select,shutil,signal,subprocess,sys,tempfile,time,uuid
from pathlib import Path
''' + IMAGE_SELECTION + f'\nPULL_ERROR_CODES = {tuple(registry_pull.PULL_ERRORS)}\n' + r'''

class Stopped(Exception): pass

def stop(*args):
    raise Stopped()

def progress(stage):
    try:
        print(json.dumps({'stage':stage}),flush=True)
    except (OSError,ValueError):
        # Progress cannot interrupt cleanup when the caller's SSH channel dies.
        pass

def prepare(config):
    if not shutil.which('docker'):
        return 6
    os.umask(0o077)
    with open('/run/acontrol-probe-image.lock','a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return 5
        return locked_prepare(config)

def locked_prepare(config):
    deadline=time.monotonic()+config['seconds']
    name='acontrol-probe-build-'+uuid.uuid4().hex
    label='org.amnezia.control.probe-builder='+name
    builder_used=False
    build=None

    def command(args,capture=True,env=None):
        if select.select([sys.stdin],[],[],0)[0]:
            raise Stopped()
        output=subprocess.PIPE if capture else subprocess.DEVNULL
        with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=output,stderr=output,
                              start_new_session=True,env=env) as process:
            try:
                while True:
                    if select.select([sys.stdin],[],[],0)[0]:
                        raise Stopped()
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        raise TimeoutError()
                    try:
                        stdout,stderr=process.communicate(timeout=min(0.2,remaining))
                    except subprocess.TimeoutExpired:
                        continue
                    return subprocess.CompletedProcess(args,process.returncode,stdout,stderr)
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def check_legacy_xray(image):
        nonlocal builder_used
        builder_used=True
        return command(['docker','run','--rm','--pull=never','--name',name,'--label',label,
                        '--network','none','--read-only','--cap-drop','ALL',
                        '--entrypoint','/usr/bin/xray',image,'version'])

    status=0
    try:
        progress('checking_image')
        image,_=local_image(config['images'],config['xray_version'],command,check_legacy_xray)
        if image is None:
            status=2
            if config['build_script']:
                progress('building_image')
                build=tempfile.TemporaryDirectory(prefix='acontrol-probe-build-',dir='/run')
                builder_used=True
                env=dict(os.environ,BUILD=build.name,BUILDER=name,BUILDER_LABEL=label)
                result=command(['bash','-c',config['build_script']],False,env)
            else:
                progress('pulling_image')
                result=command(['bash','-c',config['pull_script']],False)
            code=result.returncode
            status=code if code==0 or code in PULL_ERROR_CODES else 2
    except Stopped:
        status=7
    except TimeoutError:
        status=3
    except (Unavailable,OSError,ValueError,KeyError,IndexError):
        status=6
    finally:
        progress('cleanup')
        if builder_used:
            # A killed Docker client can leave a daemon-side build container.
            # Only containers carrying this invocation's random label are ours.
            try:
                containers=subprocess.run(['docker','ps','-aq','--filter','label='+label],
                                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=5).stdout.split()
                if containers:
                    subprocess.run(['docker','rm','-f',*(item.decode() for item in containers)],
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=5)
            except (subprocess.SubprocessError,OSError):
                status=4
        if build:
            try:
                build.cleanup()
            except OSError:
                status=4
    return status

if __name__=='__main__':
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGHUP,stop)
    try:
        sys.exit(prepare(json.loads(sys.argv[1])))
    except (Stopped,OSError):
        sys.exit(6)
'''

PREPARE_ERRORS = {
    2: ("Не удалось подготовить образ для проверки", LOCAL_IMAGE_MISSING),
    3: ("Превышено время подготовки образа для проверки", LOCAL_IMAGE_MISSING),
    4: ("Не подтверждена очистка временной подготовки образа", None),
    5: ("На сервере уже идет подготовка образа для проверки", None),
    6: ("Не удалось запустить подготовку образа для проверки", None),
    **{code: (message, LOCAL_IMAGE_MISSING) for code, message in registry_pull.PULL_ERRORS.items()},
}


def _prepare_config(transport: str, images: list[str], xray_version: str) -> dict:
    script = ""
    pull = ""
    if transport == "awg":
        script = "\n".join([
            "set -euo pipefail",
            'cd "$BUILD"',
            f"IMG={shlex.quote(AWG_PROBE_IMAGE)}",
            "log() { :; }",
            f'printf %s {shlex.quote(deploy._dockerfile_v3())} > Dockerfile',
            "printf '#!/bin/sh\\nexit 1\\n' > start.sh",
            *deploy._v3_build_lines(8, probe=True),
        ])
    else:
        refs = tuple(image for image in images if image != "amnezia-xray")
        pull = registry_pull.SHELL + "\n" + cascade.xray_pull_command(refs)
    return {"images": images, "xray_version": xray_version, "build_script": script, "pull_script": pull,
            "seconds": PREPARE_SECONDS}


async def _stop_preparation(process) -> None:
    try:
        process.stdin.write_eof()
        await asyncio.wait_for(process.wait_closed(), timeout=15)
    except (OSError, RuntimeError, TimeoutError):
        process.close()


async def _prepare(conn, config: dict, on_stage: Callable[[str], None] | None = None) -> int:
    command = "sudo -n python3 -u -c " + shlex.quote(PREPARE_WORKER) + " " + shlex.quote(json.dumps(config))
    opening = asyncio.ensure_future(asyncio.wait_for(conn.create_process(command), timeout=10))
    try:
        process = await asyncio.shield(opening)
    except asyncio.CancelledError:
        try:
            process = await opening
        except Exception:
            pass
        else:
            await _stop_preparation(process)
        raise
    async def read_stages():
        # The worker emits only these fixed names. Never forward remote output.
        for _ in range(16):
            line = await process.stdout.readline()
            if not line:
                return
            try:
                stage = json.loads(line).get("stage")
            except (ValueError, AttributeError, TypeError):
                continue
            if isinstance(stage, str) and stage in {"checking_image", "building_image", "pulling_image", "cleanup"}:
                on_stage(stage)

    reader = asyncio.create_task(read_stages()) if on_stage else None
    try:
        await asyncio.wait_for(process.wait_closed(), timeout=PREPARE_SECONDS + 15)
    except (asyncio.CancelledError, TimeoutError):
        await _stop_preparation(process)
        raise
    finally:
        if reader:
            if not reader.done():
                reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)
    return process.exit_status


def _byte_count(value, total: int = PAYLOAD_BYTES) -> int | None:
    return value if type(value) is int and 0 <= value <= total else None


def _duration(value) -> float | None:
    if type(value) in (int, float) and value >= 1e-9:
        try:
            if math.isfinite(value):
                return float(value)
        except OverflowError:
            pass
    return None


def verdict(sent: dict, received: dict, *, transport: str = "gre", purpose: str = "connectivity") -> dict:
    """Only the receiver measures delivered bytes, also carried back in its acknowledgement."""
    total = _payload_size(transport, purpose)
    exit_count = _byte_count(received.get("bytes"), total)
    acknowledged = _byte_count(sent.get("bytes"), total)
    count = exit_count if exit_count is not None else acknowledged or 0
    receiver_reported = exit_count is not None or acknowledged is not None
    sent_bytes = _byte_count(sent.get("sent"), total)
    secs = _duration(sent.get("secs"))
    exit_secs = _duration(received.get("receiver_secs"))
    receiver_secs = exit_secs or _duration(sent.get("receiver_secs"))
    ok = (exit_count == acknowledged == sent_bytes == total and sent.get("digest_matches") is True
          and not sent.get("error") and sent.get("outcome", "ok") == received.get("outcome", "ok") == "ok")
    error = ""
    if not ok:
        if sent.get("connected") is False:
            error = "Не удалось открыть тестовое соединение через туннель"
        elif not receiver_reported:
            error = "Не удалось подтвердить, сколько данных получил выход"
        elif 0 < count < total:
            error = "Через туннель получена только часть тестовых данных"
        elif count == total:
            error = "Получены все данные, но проверку не удалось подтвердить полностью"
        else:
            error = "Выход не получил тестовые данные через туннель"
    mbps, estimated = None, False
    if purpose == "speed" and exit_count is not None and exit_secs is not None:
        estimated = _timed_partial(sent, received, exit_count, acknowledged, sent_bytes, total)
        if ok or estimated:
            mbps = exit_count * 8 / exit_secs / 1e6
    elif transport != "awg" and secs and receiver_reported:
        mbps = count * 8 / secs / 1e6
    return {"status": "ok" if ok else "failed", "ok": ok, "bytes": count, "secs": secs,
            "mbps": mbps, "speed_estimated": estimated,
            "sent_bytes": sent_bytes, "receiver_secs": receiver_secs, "receiver_reported": receiver_reported,
            "error": error}


def _payload_size(transport: str, purpose: str) -> int:
    return AWG_CONNECTIVITY_BYTES if transport == "awg" and purpose == "connectivity" else PAYLOAD_BYTES


def _timed_partial(sent: dict, received: dict, exit_count: int | None, acknowledged: int | None,
                   sent_bytes: int | None, total: int) -> bool:
    if exit_count is None or not 0 < exit_count < total or received.get("stage") != "receive":
        return False
    if ((sent_bytes is not None and sent_bytes < exit_count)
            or (acknowledged is not None and acknowledged != exit_count)
            or (acknowledged == sent_bytes == exit_count and sent.get("digest_matches") is not True)):
        return False
    timed = {"timeout", "transfer_window_elapsed"}
    outcome = received.get("outcome")
    # The exit may see EOF when the sender closes after its own payload deadline.
    return outcome in timed or (outcome == "eof" and sent.get("stage") == "send" and sent.get("outcome") in timed)


def xray_configs(params: dict, peer_ip: str, exit_port: int, entry_port: int) -> tuple[dict, dict]:
    params = params | {"port": exit_port}
    exit_config = json.loads(cascade.exit_vless_config(params))
    if cascade_endpoints.family(peer_ip) == 6:
        exit_config["inbounds"][0]["listen"] = peer_ip
    exit_config["log"] = {"loglevel": "none", "access": "none"}
    exit_config["inbounds"][0].pop("sniffing", None)
    exit_config["outbounds"] = [{"tag": "block", "protocol": "blackhole"},
                                {"tag": "receiver", "protocol": "freedom", "settings": {
                                    "finalRules": [{"action": "allow", "network": "tcp",
                                                    "ip": ["127.0.0.1/32"], "port": "1"}]}}]
    exit_config["routing"] = {"rules": [{"inboundTag": ["from-entry"], "ip": ["127.0.0.1/32"],
                                         "port": "1", "outboundTag": "receiver"}]}
    outbound = json.loads(cascade.entry_gateway_config("vless", peer_ip, params, bootstrap=True))["outbounds"][0]
    entry_config = {"log": {"loglevel": "none", "access": "none"}, "inbounds": [{
        "listen": "127.0.0.1", "port": entry_port, "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": 1, "network": "tcp"}}],
        "outbounds": [outbound]}
    return entry_config, exit_config


async def _port(conn, requested: int | None, protocol: str, candidates=(), reserved=()) -> int:
    choices = (requested,) if requested is not None else candidates or tuple(
        secrets.randbelow(20000) + 30000 for _ in range(12)
    )
    for port in choices:
        if port not in reserved and await deploy.port_owner(conn, port, protocol) is None:
            return port
    raise PrerequisiteError("Для проверки нет свободного порта")


async def _event(process) -> dict:
    line = await asyncio.wait_for(process.stdout.readline(), timeout=45)
    if not line:
        raise WorkerEOF()
    try:
        value = json.loads(line)
        if isinstance(value, dict):
            return value
    except (ValueError, TypeError):
        pass
    raise RuntimeError("Временная проверка не ответила")


def _event_failure(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, WorkerEOF):
        return "eof"
    return "unknown"


def _diagnostic(stage: str, outcome: str) -> dict:
    return {"stage": stage, "outcome": outcome}


async def _transfer_result(process, role: str) -> tuple[dict, dict]:
    try:
        record = await _event(process)
    except Exception as exc:
        return {}, _diagnostic("worker_result", _event_failure(exc))
    if record.get("event") != "result":
        return {}, _diagnostic("worker_result", "unknown")
    stage, outcome = record.get("stage"), record.get("outcome")
    allowed_stages = ("connect", "handshake", "send", "acknowledgement") if role == "entry" else (
        "accept", "handshake", "receive", "acknowledgement")
    completed_stage = "acknowledgement" if role == "entry" else "receive"
    if (stage not in allowed_stages
            or outcome not in ("ok", "timeout", "transfer_window_elapsed", "eof", "unknown", "integrity_mismatch")
            or (outcome == "ok" and stage != completed_stage)):
        stage, outcome = "worker_result", "unknown"
    # Only fixed values and typed measurements leave the worker boundary.
    measurement = {"bytes": _byte_count(record.get("bytes")),
                   "receiver_secs": _duration(record.get("receiver_secs")), "stage": stage, "outcome": outcome}
    if role == "entry":
        connected = record.get("connected")
        measurement.update(sent=_byte_count(record.get("sent")), secs=_duration(record.get("secs")),
                           digest_matches=record.get("digest_matches") is True,
                           connected=connected if type(connected) is bool else None)
    return measurement, _diagnostic(stage, outcome)


async def _start(conn, config: dict):
    python = await conn.run("command -v python3", check=False, timeout=10)
    if python.exit_status != 0:
        raise PrerequisiteError("На сервере нет python3")
    process = await conn.create_process("sudo -n python3 -u -c " + shlex.quote(WORKER))
    try:
        process.stdin.write(json.dumps(config) + "\n")
    except Exception as exc:
        # Retain responsibility before the caller can register this process.
        if not await _close(process):
            raise CleanupError() from exc
        raise PrerequisiteError("Не удалось передать параметры временной проверки") from exc
    return process


async def _close(process) -> bool:
    try:
        process.stdin.write("close\n")
        process.stdin.write_eof()
    except Exception:  # An exited worker can still have a buffered cleanup event.
        pass
    try:
        cleaning, terminated = False, False
        async with asyncio.timeout(45):
            for _ in range(8):
                try:
                    item = await asyncio.wait_for(_event(process), timeout=40 if cleaning else 3)
                except TimeoutError:
                    if cleaning or terminated:
                        return False
                    # EOF cannot interrupt a socket accept/receive. TERM reaches
                    # the worker's handler and enters its finally/cleanup path.
                    process.terminate()
                    terminated = True
                    continue
                if item.get("event") == "cleaning":
                    cleaning = True
                if item.get("event") == "cleanup":
                    return item.get("ok") is True
    except (Exception, asyncio.CancelledError):
        pass
    return False


async def run(exit_conn, entry_conn, entry_ip: str, exit_ip: str, transport: str,
              entry_port: int | None = None, exit_port: int | None = None,
              entry_source_ip: str | None = None, *, purpose: str = "connectivity", prepare_missing_image: bool = False,
              reserved_exit_ports=(),
              on_progress: Callable[[str, str, str], None] | None = None) -> dict:
    """One measurement with two independently expiring remote leases."""
    if transport not in {"awg", "vless", "gre"}:
        raise ValueError("Unknown transport")
    if purpose not in {"connectivity", "speed"} or (purpose == "speed" and transport != "awg"):
        raise ValueError("Unsupported measurement purpose")
    if prepare_missing_image and transport == "gre":
        raise ValueError("GRE does not use a Docker image")
    entry_ip, exit_ip = cascade_endpoints.address(entry_ip), cascade_endpoints.address(exit_ip)
    version = cascade_endpoints.family(entry_ip)
    if version != cascade_endpoints.family(exit_ip):
        raise ValueError("Entry and exit must use the same address family")
    if entry_ip == exit_ip:
        raise ValueError("Entry and exit must be different hosts")
    source_ip = cascade_endpoints.address(entry_source_ip or entry_ip, version)
    run_id = uuid.uuid4().hex
    subnet = ipaddress.ip_network(f"198.18.{secrets.randbelow(256)}.{secrets.randbelow(64) * 4}/30")
    entry_inner, exit_inner = str(subnet[1]), str(subnet[2])
    images = (
        [cascade_awg.IMAGE, deploy.IMAGE_V3, AWG_PROBE_IMAGE]
        if transport == "awg" else [*cascade.xray_image_refs(), "amnezia-xray"]
    )
    xray_version = cascade.XRAY_VERSION
    total = _payload_size(transport, purpose)
    base = {"tag": run_id, "transport": transport, "address_family": version, "token": secrets.token_hex(24),
            "total": total, "lease": LEASE_SECONDS, "images": images, "network": str(subnet),
            "gre_key": int(run_id[:8], 16) or 1, "xray_version": xray_version}
    configs = []
    processes = []
    diagnostics = {role: _diagnostic("setup", "not_started") for role in ("entry", "exit")}
    result = {"transport": transport, "measurement": transport, "purpose": purpose, "run_id": run_id,
              "requested_bytes": total, "status": "unavailable", "ok": None,
              "bytes": 0, "secs": None, "mbps": None, "speed_estimated": False,
              "receiver_reported": False, "diagnostics": diagnostics,
              "error": "Проверка не запущена"}
    cleanup_failed = []
    starting_role = "exit"
    starting_stage = "setup"
    transferring = cancelled = False

    def report(role, stage, status="running"):
        if on_progress:
            on_progress(role, stage, status)

    try:
        if transport != "gre":
            starting_role = "entry"
            starting_stage = "checking_port"
            report("entry", "preparing")
            protocol = "udp" if transport == "awg" else "tcp"
            entry_port = await _port(entry_conn, entry_port if transport == "awg" else None, protocol,
                                     cascade_awg.PORTS if transport == "awg" else ())
            report("entry", "queued", "pending")
            starting_role = "exit"
            report("exit", "preparing")
            exit_port = await _port(exit_conn, exit_port if transport == "awg" else None, protocol,
                                    cascade.VLESS_PORTS if transport == "vless" else cascade_awg.PORTS,
                                    reserved_exit_ports)
            if transport == "awg":
                result.update(entry_port=entry_port, exit_port=exit_port)
            report("exit", "queued", "pending")
            starting_stage = "setup"
        if prepare_missing_image:
            prepare_config = _prepare_config(transport, images, xray_version)

            async def prepare_side(role, conn):
                report(role, "checking_image")
                try:
                    if on_progress:
                        code = await _prepare(conn, prepare_config, lambda stage: report(role, stage))
                    else:
                        code = await _prepare(conn, prepare_config)
                except Exception:
                    report(role, "failed", "error")
                    raise
                report(role, "ready" if code == 0 else "failed", "running" if code == 0 else "error")
                return code

            statuses = await asyncio.gather(prepare_side("exit", exit_conn), prepare_side("entry", entry_conn),
                                           return_exceptions=True)
            codes = [status if isinstance(status, int) else 3 if isinstance(status, TimeoutError) else 6
                     for status in statuses]
            code = 4 if 4 in codes else next((code for code in codes if code != 0), 0)
            if code != 0:
                for role, side_code in zip(("exit", "entry"), codes):
                    _, reason = PREPARE_ERRORS.get(side_code, PREPARE_ERRORS[6])
                    outcome = {0: "ok", 3: "timeout"}.get(side_code, reason or "unknown")
                    diagnostics[role] = _diagnostic("preparing_image", outcome)
                result["failed_side"] = "exit" if codes[0] == code else "entry"
                result["error"], result["reason"] = PREPARE_ERRORS.get(code, PREPARE_ERRORS[6])
                if code == 4:
                    result.update(status="failed", ok=False)
                return result
        if transport == "awg":
            params = cascade_awg.new_params() | {"entry_ip": entry_ip, "exit_ip": exit_ip,
                "entry_port": entry_port, "exit_port": exit_port, "entry_inner": entry_inner,
                "exit_inner": exit_inner}
        elif transport == "vless":
            entry_config, exit_config = xray_configs(cascade.new_vless_params(), exit_ip, exit_port, entry_port)
        for role, own_ip, peer_ip, own_inner, peer_inner, port in (
            ("exit", exit_ip, source_ip if transport == "gre" else entry_ip, exit_inner, entry_inner, exit_port),
            ("entry", entry_ip, exit_ip, entry_inner, exit_inner, entry_port),
        ):
            tag = run_id + ("x" if role == "exit" else "e")
            cfg = base | {"role": role, "tag": tag, "interface": "acp" + run_id[:10],
                "container": "acontrol-probe-" + tag, "own_ip": own_ip, "peer_ip": peer_ip,
                "inner": own_inner, "peer_inner": peer_inner, "port": port}
            peer_source = source_ip if role == "exit" else exit_ip
            cfg["peer_source"] = peer_source
            rule_parts = []
            if transport == "gre": rule_parts.append(["-p", "gre", "-s", peer_source])
            if transport == "awg": rule_parts.append(["-p", "udp", "-s", peer_source, "--dport", str(port)])
            if transport == "vless" and role == "exit": rule_parts.append(["-p", "tcp", "-s", peer_source, "--dport", str(port)])
            if transport != "vless": rule_parts.append(["-i", cfg["interface"], "-s", peer_inner + "/32", "-d", own_inner + "/32", "-p", "tcp"])
            cfg["cleanup_rules"] = [["INPUT", *parts, "-m", "comment", "--comment", tag, "-j", "ACCEPT"] for parts in rule_parts]
            if transport == "awg" or (transport == "vless" and role == "exit"):
                protocol = "udp" if transport == "awg" else "tcp"
                cfg["cleanup_rules"].append(["INPUT", "-p", protocol, "!", "-s", peer_source,
                    "--dport", str(port), "-m", "comment", "--comment", tag, "-j", "DROP"])
            if transport == "awg":
                cfg["awg_config"] = cascade_awg.config(role, params).replace("FwMark = 1024", "FwMark = 0").replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = " + peer_inner + "/32")
            if transport == "vless":
                cfg["xray_config"] = exit_config if role == "exit" else entry_config
                cfg["peer_port"] = exit_port if role == "entry" else entry_port
            configs.append(cfg)
        for role, conn, cfg in zip(("exit", "entry"), (exit_conn, entry_conn), configs):
            starting_role = role
            report(role, "preparing")
            process = await _start(conn, cfg)
            processes.append((role, process))
            ready = await _event(process)
            if ready.get("event") != "ready":
                result["failed_side"] = role
                report(role, "failed", "error")
                fallback = "Выход не готов к проверке" if role == "exit" else "Вход не готов к проверке"
                reason = ready.get("error")
                result["error"] = REASONS.get(reason, fallback) if isinstance(reason, str) else fallback
                if reason == LOCAL_IMAGE_MISSING:
                    result["reason"] = LOCAL_IMAGE_MISSING
                    diagnostics[role] = _diagnostic("checking_image", LOCAL_IMAGE_MISSING)
                else:
                    diagnostics[role] = _diagnostic("setup", "unknown")
                return result
            if role == "exit":
                configs[1]["receiver_port"] = ready["receiver_port"]
            elif transport == "vless":
                prerequisite = ready.get("prerequisite_tcp")
                if isinstance(prerequisite, dict) and type(prerequisite.get("ok")) is bool:
                    ok = prerequisite["ok"]
                    result["prerequisite_tcp"] = {
                        "ok": ok, "error": "" if ok else "Не удалось подключиться к TCP-порту VLESS",
                    }
            diagnostics[role] = _diagnostic("ready", "ok")
            report(role, "ready")
        report("exit", "transferring")
        report("entry", "transferring")
        transferring = True
        active = []
        for role, process in processes:
            try:
                process.stdin.write("go\n")
            except Exception as exc:
                diagnostics[role] = _diagnostic("start_transfer", _event_failure(exc))
            else:
                active.append((role, process))
        events = await asyncio.gather(*(_transfer_result(process, role) for role, process in active))
        measurements = {}
        for (role, _), (record, diagnostic) in zip(active, events):
            diagnostics[role] = diagnostic
            if record:
                measurements[role] = record
        if measurements:
            result.update(verdict(measurements.get("entry", {}), measurements.get("exit", {}),
                                  transport=transport, purpose=purpose))
        else:
            result["error"] = "Не удалось получить результаты временной проверки"
        if transport == "vless": result.update(entry_port=entry_port, exit_port=exit_port)
    except CleanupError:
        cleanup_failed.append(starting_role)
        diagnostics[starting_role] = _diagnostic(starting_stage, "unknown")
        result["error"] = CLEANUP_ERROR
    except PrerequisiteError as exc:
        diagnostics[starting_role] = _diagnostic(starting_stage, "unknown")
        result["error"] = str(exc)
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        diagnostics[starting_role] = _diagnostic(starting_stage, _event_failure(exc))
        result["error"] = "Не удалось подготовить или завершить временную проверку"
    except asyncio.CancelledError:
        cancelled = True
        for role in ("entry", "exit"):
            report(role, "cancelled", "error")
        raise
    finally:
        if not transferring and not cancelled and result.get("ok") is not True and not result.get("failed_side"):
            result["failed_side"] = starting_role
        if processes:
            for role, _ in processes:
                report(role, "cleanup", "error" if role == result.get("failed_side") else "running")
            cleanup = asyncio.gather(*(_close(process) for _, process in processes))
            try:
                confirmed = await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                await cleanup
                raise
            cleanup_failed.extend(role for (role, _), ok in zip(processes, confirmed) if not ok)
            transfer_failed = (not result.get("speed_estimated") and
                               (result.get("status") == "failed" or transferring and result.get("ok") is not True))
            for (role, _), ok in zip(processes, confirmed):
                failed = cancelled or not ok or role == result.get("failed_side") or transfer_failed
                report(role, "cancelled" if cancelled else "failed" if failed else "completed",
                       "error" if failed else "done")
        if cleanup_failed:
            result.update(status="failed", transfer_ok=result["ok"], ok=False, reason=None,
                          cleanup_failed=cleanup_failed, error=result["error"] or CLEANUP_ERROR)
            if purpose == "speed":
                result.update(mbps=None, speed_estimated=False)
    return result
