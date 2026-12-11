"""Implémentation RAG persistante et repli BM25 pour KONAN."""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from threading import Lock
from typing import Any

from threat_hunting import config

try:
    import numpy as np
except ImportError:
    np = None

KNOWLEDGE = (
    ('network-port-scan','Reconnaissance de ports','Plusieurs ports ciblés depuis une même source dans une courte fenêtre. Vérifier états S0/REJ, scanner autorisé et inventaire.', ['possible_port_scan','port scan','reconnaissance','service discovery','balayage de ports'], ['T1046','T1595']),
    ('network-host-scan','Balayage horizontal d’hôtes','Un même port testé sur de nombreux hôtes peut indiquer découverte réseau ou mouvement latéral.', ['possible_host_scan','host sweep','horizontal scan','many hosts','balayage horizontal'], ['T1046','T1018']),
    ('network-burst','Rafale de connexions','Volume élevé de connexions en peu de temps. Comparer au rôle de l’hôte et aux usages légitimes.', ['connection_burst','burst','flood','volume de connexions'], []),
    ('network-failed','Connexions échouées','Un fort taux de S0 ou REJ peut venir d’un sondage, d’un service arrêté, d’un pare-feu ou d’une erreur.', ['high_failed_connections','failed connections','rejected','S0','REJ','échec'], ['T1046']),
    ('network-dns-tunnel','Tunneling DNS','Nombreux sous-domaines uniques à forte entropie, requêtes TXT ou NULL; exclure CDN, antivirus et télémétrie.', ['possible_dns_tunneling','dns','tunneling','entropy','TXT','subdomains','NXDOMAIN'], ['T1071.004','T1572']),
    ('network-dga','Domaines générés algorithmiquement','Domaines aléatoires et réponses NXDOMAIN suggèrent un DGA. Corréler avec les connexions suivantes.', ['dga','nxdomain','random domains','algorithm','domaines aléatoires'], ['T1568.002']),
    ('network-beaconing','Beaconing réseau','Connexions périodiques à faible jitter vers une destination externe. Vérifier processus, volumes et réputation.', ['possible_beaconing','beacon','periodic','periodic outbound','regular interval','command and control','C2'], ['T1071','T1573']),
    ('network-exfiltration','Exfiltration de données','Volume sortant supérieur au reçu vers une destination externe. Vérifier sauvegardes et autorisations.', ['possible_data_exfiltration','exfiltration','upload','large upload','data transfer','volume sortant'], ['T1048','T1041','T1567']),
    ('network-odd-port','Port sortant inhabituel','Flux sortant vers un port peu courant. Un port seul ne prouve rien.', ['suspicious_outbound_port','non-standard port','reverse shell','port non standard'], ['T1571']),
    ('network-bruteforce','Force brute sur services','Tentatives répétées SSH, RDP, SMB ou FTP. Rechercher un succès après les échecs.', ['brute force','password spraying','ssh','rdp','authentication failure','repeated failure'], ['T1110']),
    ('network-lateral','Mouvement latéral','Connexions SMB, RDP, WinRM ou SSH inhabituelles entre postes internes.', ['lateral movement','smb','winrm','psexec','remote services','internal workstations'], ['T1021','T1570']),
    ('network-proxy-tor','Proxy, Tor et tunnels','Relais intermédiaires ou nœuds Tor peuvent masquer la destination. Vérifier les usages autorisés.', ['proxy','tor','anonymization','relay'], ['T1090']),
    ('network-tls','Anomalies TLS','Certificat auto-signé, SNI absent ou incohérent, empreinte rare. Corréler périodicité et réputation.', ['tls','ssl','certificate','sni','self-signed','missing SNI'], ['T1573']),
    ('network-http','Trafic HTTP suspect','Téléchargements d’exécutables, User-Agent inhabituel ou POST répétés. Contrôler les hashes.', ['http','user-agent','download','executable','tool transfer'], ['T1105','T1071.001']),
    ('network-ddos','Déni de service','Débit massif, SYN sans réponse ou amplification UDP vers une cible.', ['ddos','dos','syn flood','amplification'], ['T1498','T1499']),
    ('network-arp','Interception réseau local','Réponses ARP, LLMNR ou NBT-NS anormales pouvant indiquer une interception.', ['arp spoofing','llmnr','nbt-ns','man in the middle','poisoning'], ['T1557']),
    ('guide-triage','Triage IDS/SIEM','Vérifier la signature, retrouver les flux associés, chercher les éléments contraires et conclure avec des preuves indépendantes.', ['ids','siem','suricata','wazuh','triage','alert','alerte'], []),
    ('guide-cti','Interprétation CTI','Une recherche CTI n’est pas un verdict. Une absence de correspondance n’innocente pas un IOC.', ['ioc','cti','reputation','threat intelligence','indicator','nothing found'], []),
)

VECTOR_DIMENSIONS = 384
_STOPWORDS = frozenset("une des les dans pour avec sur par est pas que qui peut aux vers plus mais cette sont the and for from that this are not may pourrait observed".split())
_collection = None
_client = None
_embedder = None
_lock = Lock()

def _tokens(text: Any) -> list[str]:
    if not isinstance(text, str): text = json.dumps(text, sort_keys=True, default=str)
    flat = unicodedata.normalize('NFKD', text.lower()).encode('ascii','ignore').decode()
    return [w for w in re.findall(r'[a-z0-9_.:-]+', flat) if len(w) >= 2 and w not in _STOPWORDS]

def _embedding(text: Any):
    if np is None: return None
    v=np.zeros(VECTOR_DIMENSIONS,dtype=np.float32)
    for token in _tokens(text):
        d=hashlib.blake2b(token.encode(),digest_size=8).digest()
        v[int.from_bytes(d[:4],'big')%VECTOR_DIMENSIONS]+=1.0 if d[4]&1 else -1.0
    n=np.linalg.norm(v)
    return v/n if n else v

def _get_collection():
    global _collection,_client
    if not config.RAG_CHROMA_ENABLED: return None
    if _collection is not None: return _collection
    try:
        import chromadb
        config.RAG_PERSIST_DIR.mkdir(parents=True,exist_ok=True)
        _client=chromadb.PersistentClient(path=str(config.RAG_PERSIST_DIR))
        _collection=_client.get_or_create_collection(name=config.RAG_COLLECTION,metadata={'hnsw:space':'cosine'})
    except Exception:
        _collection=None
    return _collection

def rebuild_index(force=False):
    collection=_get_collection()
    if collection is None: return {'status':'unavailable','indexed':0}
    items=[]
    for ident,title,text,tags,mitre in KNOWLEDGE:
        items.append({'id':f'soc::{ident}', 'text':text, 'title':title, 'source':'KONAN built-in SOC knowledge', 'source_type':'general','document_type':'soc_playbook','language':'fr','technique_id':','.join(mitre),'chunk_id':'0'})
    stix=Path(config.MITRE_STIX_PATH)
    if stix.exists():
        bundle=json.loads(stix.read_text(encoding='utf-8'))
        allowed={'attack-pattern','x-mitre-tactic','intrusion-set','malware','tool','campaign','x-mitre-data-source','x-mitre-data-component','x-mitre-detection-strategy','x-mitre-analytic'}
        for obj in bundle.get('objects',[]):
            if obj.get('type') not in allowed or obj.get('revoked') or obj.get('x_mitre_deprecated'): continue
            ext=next((r for r in obj.get('external_references',[]) if r.get('source_name')=='mitre-attack'),{})
            tid=ext.get('external_id') or ''
            title=obj.get('name') or tid or obj.get('type')
            text=f"{title}\n{obj.get('description') or ''}"
            oid=obj.get('id') or hashlib.sha256(text.encode()).hexdigest()
            items.append({'id':f'mitre::{oid}', 'text':text[:600], 'title':title,'source':'MITRE ATT&CK Enterprise STIX 20.1','source_type':'general','document_type':obj.get('type','stix'),'language':'en','technique_id':tid,'stix_type':obj.get('type',''),'version':'20.1','url':ext.get('url') or '', 'chunk_id':'0'})
    with _lock:
        existing=set(collection.get(include=[]).get('ids',[]))
        fresh=[i for i in items if i['id'] not in existing]
        if fresh:
            try:
                embeddings=[_embedding(i['text']).tolist() if _embedding(i['text']) is not None else [0.0]*VECTOR_DIMENSIONS for i in fresh]
                collection.add(ids=[i['id'] for i in fresh],documents=[i['text'] for i in fresh],embeddings=embeddings,metadatas=[{k:str(v)[:500] for k,v in i.items() if k not in ('id','text')} for i in fresh])
            except Exception:
                return {'status':'error','indexed':0,'total':len(items)}
    return {'status':'ok','indexed':len(fresh),'total':len(items)}


def retrieve_knowledge(query:str,limit:int=5,mitre_index:dict[str,dict[str,Any]]|None=None,agent:str|None=None,document_types:list[str]|None=None)->list[dict[str,Any]]:
    candidates=[]
    for ident,title,text,tags,mitre in KNOWLEDGE:
        candidates.append({'id':ident,'title':title,'text':text,'tags':tags,'mitre':mitre,'document_type':'soc_playbook','source_type':'general','source':'KONAN built-in SOC knowledge','references':[f'https://attack.mitre.org/techniques/{x.replace(".","/")}/' for x in mitre]})
    for tid,entry in (mitre_index or {}).items():
        candidates.append({'id':tid,'title':entry.get('name') or tid,'text':str(entry.get('description') or ''),'tags':entry.get('tactics',[]),'document_type':'attack-pattern','source_type':'general','source':'MITRE ATT&CK Enterprise STIX','technique_id':tid,'tactic':','.join(entry.get('tactics',[])),'url':entry.get('url')})
    docs=[Counter(_tokens(f"{c['id']} {c['title']} {c['text']} {' '.join(c.get('tags',[]))}")) for c in candidates]
    terms=set(_tokens(query)); average=sum(sum(d.values()) for d in docs)/max(1,len(docs)); scored=[]
    for item,doc in zip(candidates,docs):
        length=sum(doc.values()); score=0.0
        for term in terms:
            if term not in doc: continue
            frequency=sum(1 for d in docs if term in d)
            idf=math.log(1+(len(docs)-frequency+0.5)/(frequency+0.5))
            score+=idf*doc[term]*2.2/(doc[term]+1.2*(0.25+0.75*length/average))
        if score: scored.append((score,item))
    scored.sort(key=lambda p:(-p[0],str(p[1]['id'])))
    return [dict(item,relevance=round(score,3),retrieval='bm25') for score,item in scored[:limit]]
