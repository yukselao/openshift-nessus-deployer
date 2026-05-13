# openshift-nessus-deployer

OpenShift (veya tek-node CRC) üzerine **Tenable Security Center tarafından
yönetilen** bir Nessus scanner'ı kurar, hazır olmasını bekler ve Security
Center'a otomatik kaydeder. `config.yaml`'ı doldur, `install.py`'yi çalıştır —
bitti.

Sökme için `uninstall.py`: SC'den kaydı kaldırır, OpenShift kaynaklarını siler.

## İçerik

```
openshift-nessus-deployer/
├── install.py                 # Tek komut kurulum (config.yaml -> kur + SC'ye ekle)
├── uninstall.py               # Tek komut kaldırma (SC'den sil + namespace sil)
├── config.yaml.example        # Template — kopyala ve doldur
├── requirements.txt           # PyYAML + requests
├── manifests/
│   └── nessus-scanner.yaml    # 5 kaynak: Namespace, Secret, Deployment, Service, Route
└── lib/
    ├── sc_client.py           # Tenable Security Center REST client (scanner + zone)
    └── ocp.py                 # `oc` CLI wrapper'ları
```

Bu proje **bağımsızdır** — başka bir repoya veya dizine bağımlılığı yoktur.
Tek dış gereklilikler: Python 3.9+ ve `oc` CLI.

## Önkoşullar

- **Python 3.9+** (`python3 --version`)
- **`oc` CLI** kurulu ve PATH'te. CRC kullanıyorsan: `eval $(crc oc-env)` ile
  oturum-bazlı PATH'e ekleyebilirsin, ya da `/usr/local/bin/oc`'a sembolik
  link yapabilirsin.
- Hedef OpenShift / CRC cluster'ına erişim (script `oc login` yapar veya zaten
  login olduğun session'ı kullanır).
- Erişilebilir bir **Tenable Security Center** instance + API access key
  + secret key.

## Adım adım kurulum

### 1. Sanal ortam ve bağımlılıklar

```bash
cd /path/to/openshift-nessus-deployer

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

> `.venv/` `.gitignore`'da; her geliştirici kendi makinasında oluşturur.

### 2. Konfigürasyon dosyasını hazırla

```bash
cp config.yaml.example config.yaml
```

`config.yaml`'ı aç ve aşağıdaki blokları doldur:

- **`security_center`** — SC URL'i, API access/secret key. (SC UI →
  Username → API Keys → Generate)
- **`openshift`** — API endpoint, kullanıcı, parola. CRC için default'lar
  doğrudur; production cluster için kendi bilgilerini ver. Eğer manuel
  `oc login` yaptıysan bu blok yine de gerekir (login geçerliyse override
  edilmez, ama bilgi kaynağı olarak kullanılır).
- **`nessus`** — namespace, scanner adı (SC'de görünen), Nessus admin
  kullanıcı/parolası, image tag, route external port.
- **`timing`** — `pod_ready_timeout_seconds` (default 300), `nessus_internal_boot_seconds`
  (default 120). Yavaş image pull'lar için artır.
- **`zones.attach`** — `all` (default, önerilen), `none`, ya da bir ID
  listesi (`[2, 5]`). `all` SC'de tanımlı tüm scan zone'larını çekip
  scanner'ı hepsine ekler.

> `config.yaml` **`.gitignore`'dadır** — secret'lar commit'lenmez. Aman
> dikkat et bu dosyayı kazara stage'leme.

### 3. Kur

```bash
python install.py
```

Yapılan adımlar (logda 6 başlık):

1. **Manifest apply** — namespace + secret + deployment + service + route
   (idempotent: `oc apply -f -` stdin'den).
2. **anyuid SCC bind** — `nessus-sa` ServiceAccount oluştur, `anyuid` SCC'sini
   ona bağla, deployment'ı bu SA ile çalışacak şekilde patch'le. OpenShift
   default `restricted-v2` SCC'si Tenable image'ının root UID isteğini
   reddettiği için bu zorunlu.
3. **Pod Ready beklemesi** — `oc rollout status` + `oc wait --for=Ready`.
4. **Nessus iç boot beklemesi** — pod TCP 8834'ü dinlemeye başlasa bile içsel
   plugin compile / API init için ek bekleme.
5. **Route URL'i alma** — `oc get route ... -o jsonpath`.
6. **SC'ye scanner kaydi** — `GET /rest/zone` ile tüm zone ID'leri çekilir,
   `POST /rest/scanner` payload'una `zones=[{id: N}...]` olarak eklenir
   (`config.yaml`'deki `zones.attach` değerine göre).

Komutun sonunda Web UI URL'ini görürsün:
`https://<route-host>/`

### 4. Doğrula

```bash
# Pod calisiyor mu?
oc -n mssp-tenant-acme get pod -l app=nessus-scanner

# SC'de scanner var mi?
python -c "
import sys, yaml; sys.path.insert(0, '.')
from lib.sc_client import SCClient
cfg = yaml.safe_load(open('config.yaml'))['security_center']
sc = SCClient(cfg['url'], cfg['access_key'], cfg['secret_key'])
for s in sc.list_scanners():
    print(f\"{s['id']:>4} {s['name']:<30} {s.get('ip','')}\")
"

# Zone'a baglandi mi?
python -c "
import sys, yaml, json; sys.path.insert(0, '.')
from lib.sc_client import SCClient
cfg = yaml.safe_load(open('config.yaml'))['security_center']
sc = SCClient(cfg['url'], cfg['access_key'], cfg['secret_key'])
for z in sc.list_zones():
    sc_names = [s['name'] for s in z.get('scanners', [])]
    print(f\"zone {z['id']} '{z['name']}': scanners={sc_names}\")
"
```

### 5. Kaldır

```bash
python uninstall.py
```

Sıra: SC'den scanner kaydını sil → anyuid SCC binding'i kaldır → namespace'i
komple sil → doğrula. Aynı `config.yaml`'ı kullanır.

## Sık karşılaşılan sorunlar

### `BackOff` / `CrashLoopBackOff`

Genelde SCC sorunu (script 2. adımda bunu zaten çözüyor). Manuel patch
gerekirse:

```bash
oc -n <ns> logs -l app=nessus-scanner --tail=50
# "permission denied" benzeri hata varsa SCC sorunu
oc -n <ns> describe pod <pod-name>
```

### SC'de scanner `status=16` (Unable to connect)

Beklenen senaryo: SC ile OpenShift cluster arasında DNS/network problemi var.
Tipik CRC örneği: SC harici bir host'ta, route URL `*.apps-crc.testing`
(CRC-lokal DNS). SC bu adresi resolve edemiyor. Çözüm: SC sunucusunun
`/etc/hosts`'una CRC VM IP'sini ekle, veya DNS forwarding kur. Production
cluster'da Route URL public DNS'te çözülüyorsa bu sorun çıkmaz. Script'in
kapsamı dışı.

### `image pull backoff` (offline ortam)

Manifest default `imagePullPolicy: IfNotPresent`. Image local'de yoksa pull
denenir. Air-gapped ortamda image'ı CRC içine elle yükle:

```bash
docker pull tenable/nessus:10.8.4-ubuntu                      # online makinede
docker save tenable/nessus:10.8.4-ubuntu | gzip > nessus.tar.gz
crc cp nessus.tar.gz /tmp/                                    # offline makinede
crc ssh -- "sudo podman load -i /tmp/nessus.tar.gz"
# config.yaml'da image tag'ini 10.8.4-ubuntu olarak guncelle, sonra install.py
```

### `oc: command not found`

```bash
brew install openshift-cli     # macOS
# veya CRC ile gelen oc'yi kullan
eval $(crc oc-env)
```

### TLS verify hatalari

SC ve CRC ikisi de default self-signed cert sunar. Script HTTP isteklerini
`verify=False` ile yapar; `oc login` `--insecure-skip-tls-verify=true` ile
yapılır (config'ten kontrol edilir). Production'da CA imzalı cert kurarsan
`config.yaml.openshift.insecure_skip_tls_verify` ve `lib/sc_client.py`'deki
`verify_tls` parametresini `true` yap.

## API referansları

- Tenable Security Center: https://docs.tenable.com/security-center/api/
  - `GET /rest/zone` — scan zone listesi
  - `POST /rest/scanner` — `zones=[{"id": N}]` ile zone bağlama (atomik)
  - `DELETE /rest/scanner/{id}` — scanner kaydını sil
- OpenShift `oc`: https://docs.openshift.com/container-platform/latest/cli_reference/
