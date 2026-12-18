# ES User Manager

เว็บเดียวสำหรับจัดการ **native (local) users และ roles** ของ Elasticsearch หลาย cluster พร้อมกัน
เขียนด้วย Go, binary เดียว, **stateless — ไม่มี database** ทุกครั้งที่เปิดหน้าเว็บจะดึง user/role สดจาก `_security` API ของทุก cluster แล้ว merge ให้ดู

![users](docs/users.png)

![roles](docs/roles.png)

![api keys](docs/apikeys.png)

![reset password](docs/user-dialog.png)

## ทำอะไรได้บ้าง

| ฟีเจอร์ | รายละเอียด |
|---|---|
| Cross-cluster user matrix | user 1 แถว × cluster ทุกตัวเป็นคอลัมน์ เห็นทันทีว่า user นี้เข้า cluster ไหนได้ ด้วย role อะไร, disabled หรือไม่ |
| ตรวจความไม่สอดคล้อง | badge `roles differ` (user เดียวกันแต่ role ไม่ตรงกันข้าม cluster), `definition differs` (role ชื่อเดียวกันแต่สิทธิ์ต่างกัน) |
| Reset password | เลือกหลาย cluster ได้ในครั้งเดียว, generate (crypto random 20 ตัว) หรือกำหนดเอง, ใช้ password เดียวกันทุก cluster หรือแยกต่อ cluster — password แสดงครั้งเดียว ไม่ถูกเก็บ/ไม่ถูก log |
| User CRUD | create, แก้ roles, enable/disable, delete (ต้องพิมพ์ชื่อยืนยัน), copy user ไป cluster ที่ยังไม่มี |
| Role CRUD | ดู cluster/index privileges + user ที่ถือ role, แก้ JSON, **copy role ไป cluster อื่น**, delete |
| Offboarding / bulk | ติ๊กเลือกหลาย user ในตาราง → Disable / Enable / Delete **ทุก cluster ที่ user นั้นมีอยู่** ในครั้งเดียว; ในหน้า user มีปุ่ม "Disable ทุก cluster" |
| Sync roles | user ที่ `roles differ` → เลือก cluster ต้นแบบ, ดู preview `+ เพิ่ม / − ลบ` ต่อ cluster แล้วกด sync |
| Role diff | เทียบ definition ของ role เดียวกันระหว่าง 2 cluster แบบ line diff (ไม่สน key order / transient_metadata) |
| API Keys | ดู API key ทุก cluster: owner, วันสร้าง/หมดอายุ, status, badge **ไม่มีวันหมดอายุ / ใกล้หมดอายุ (14 วัน)**; invalidate หลาย key พร้อมกัน (key ที่ tool ใช้เอง และ key ของ protected user ถูกกันไว้) |
| Password policy | ความยาว, ตัวพิมพ์ใหญ่/เล็ก, ตัวเลข, อักขระพิเศษ, ห้ามมี username, ห้ามคำเดาง่าย — บังคับที่ server, UI แสดง checklist ขณะพิมพ์ |
| Export CSV (Access Review) | `users.csv`, `roles.csv`, `apikeys.csv` ทุกแถวมี `generated_at` + `generated_by`; cluster ที่อ่านไม่ได้จะมีแถว `ERROR` (ไม่เงียบ), กัน CSV formula injection, มี BOM ให้ Excel อ่านภาษาไทยได้; viewer (auditor) export ได้ |
| Protection | `protection.users` (default `elastic` + service account ทุก cluster) แก้ไม่ได้ทุกกรณี; `protection.roles` (default `superuser`) มอบให้ใครใหม่ไม่ได้; ห้ามแก้ roles / disable / ลบบัญชีที่ตัวเอง login อยู่ |
| กันการยกสิทธิ์ (privilege escalation) | service account ของเครื่องมือมี `manage_security` ซึ่งเทียบเท่า superuser จึงบังคับว่า admin ที่**ไม่ใช่ superuser**: สร้าง/แก้/ลบ/มอบ role ที่ privileged ไม่ได้ (ดูจาก definition จริง: `cluster` อย่าง `all`, `manage_security`, `manage_api_key`…, `run_as`, `.security*`, `allow_restricted_indices`), แก้ role ที่ใช้ login เข้า esum ไม่ได้, มอบ admin role ไม่ได้ และแก้ user ที่ถือ role เหล่านี้ไม่ได้ (reset password, roles, disable, delete) — superuser ทำได้ตามปกติ |
| Session ถูกตรวจซ้ำ | ก่อนทุกการแก้ไข esum ถาม auth cluster ว่าผู้กดยังอยู่, ยัง enabled และยังมี admin role (native/reserved realm) — ถอด role หรือ disable ใน ES แล้วมีผลทันที ไม่ต้องรอ cookie หมดอายุ |
| Reserved protection | `elastic`, `kibana_system`, role `superuser` ฯลฯ ทำได้แค่ reset password / ดู |
| Partial failure | cluster ไหนล่มก็แสดง error แค่ cluster นั้น ที่เหลือทำงานต่อ; ทุก action รายงานผลแยกต่อ cluster |
| Login ด้วย Elasticsearch user | กรอก user/password ของ ES → ตรวจกับ `auth.cluster` ผ่าน `_security/_authenticate` → ผ่านเฉพาะคนที่มี `admin_roles` (default `superuser`) หรือ `viewer_roles` |
| RBAC ของตัวเว็บ | `admin` (แก้ไขได้) / `viewer` (ดูอย่างเดียว — เหมาะกับ auditor) map จาก role ใน ES |
| Audit log | ทุก write action log เป็น JSON ไป stdout: actor, action, target, cluster, ok/error → ส่งเข้า Elastic/SIEM ได้เลย |
| Per-cluster read-only | ตั้ง `read_only: true` เพื่อกันการแก้ไข cluster สำคัญจากเครื่องมือนี้ |

## Architecture

```
          Browser ──login(user/pass)──┐
                       │              ▼  GET /_security/_authenticate
                       │        auth.cluster (เช่น prod-dc1)
                       │        → มี role superuser / esum_admin / esum_viewer ?
                       │  session cookie (HMAC-signed, HttpOnly, SameSite=Strict, TTL 30m)
                       ▼
        ┌──────────────────────────────┐
        │  esum  (Go, stateless)       │  replicas: N  ← scale ได้ เพราะไม่มี state
        │  ├─ embedded web UI          │
        │  ├─ service: fan-out/merge   │
        │  └─ audit log → stdout       │
        └──────┬──────────┬────────────┘
   goroutine   │          │          │   (concurrent, timeout ต่อ cluster)
               ▼          ▼          ▼
         ES prod-dc1  ES prod-dc2   ES uat
         GET  /_security/user | /_security/role
         PUT  /_security/user/{u}  · POST .../_password
         PUT  /_security/user/{u}/_enable|_disable
         PUT|DELETE /_security/role/{r}
```

Source of truth = Elasticsearch เอง จึงไม่มีปัญหา data drift ระหว่าง DB ของเครื่องมือกับ cluster

## เริ่มใช้งาน

### 1. สร้าง service account ในแต่ละ cluster

```bash
curl -u elastic -X PUT "$ES/_security/role/esum_manager" -H 'Content-Type: application/json' \
  -d @deploy/elasticsearch-role.json
curl -u elastic -X PUT "$ES/_security/user/esum_svc" -H 'Content-Type: application/json' \
  -d '{"password":"<strong-password>","roles":["esum_manager"]}'
```

หรือใช้ API key: `POST /_security/api_key` แล้วเอา `encoded` ไปใส่ `api_key`
(ถ้าจะให้แค่ดู ใช้ privilege `read_security` แทน `manage_security` และตั้ง `read_only: true`)

### 2. Config

```bash
cp config.example.yaml config.yaml   # แก้ cluster ของเรา
export ESUM_ADMIN_PASSWORD=... ES_PROD_DC1_PASSWORD=...
go run ./cmd/esum -config config.yaml   # http://localhost:8080
```

secret ทุกตัวเขียนเป็น `${ENV}` ใน YAML แล้ว inject ผ่าน env (K8s Secret / Vault / Azure Key Vault CSI)

### 3. Deploy บน Kubernetes

```bash
git checkout v0.2.0
docker build --build-arg VERSION=v0.2.0 -t <registry>/es-user-manager:v0.2.0 .
kubectl apply -f deploy/k8s.yaml   # แก้ Secret/ConfigMap/image ก่อน
```

image เป็น distroless nonroot, readOnlyRootFilesystem, ~10 MB

### 4. วางหลัง reverse proxy แบบ sub-path (ไม่บังคับ)

หน้าเว็บเรียก API แบบ relative (`api/...`) จึงวางไว้ใต้ path ย่อยได้ เช่น `https://tools.example/esum/`
ให้ proxy **ตัด prefix ออก** ก่อนส่งต่อ และ URL ต้องลงท้ายด้วย `/`

```nginx
location = /esum { return 301 /esum/; }             # ไม่มี / ท้าย → api/ จะชี้ไปผิดที่
location /esum/ {
  proxy_set_header X-Forwarded-Prefix /esum;          # cookie จะผูกกับ /esum เท่านั้น
  proxy_set_header X-Forwarded-Proto  $scheme;        # https → cookie ได้ Secure
  proxy_pass http://esum:8080/;                       # / ท้าย proxy_pass = ตัด /esum ออก
}
```

Kubernetes ingress-nginx:

```yaml
metadata:
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /$2
    nginx.ingress.kubernetes.io/x-forwarded-prefix: /esum
spec:
  rules:
    - http:
        paths:
          - path: /esum(/|$)(.*)
            pathType: ImplementationSpecific
            backend: { service: { name: es-user-manager, port: { number: 8080 } } }
```

**Session cookie** ผูก `Path` ตาม header `X-Forwarded-Prefix` ที่ proxy ส่งมา เช่น `/esum`
browser จึงไม่ส่ง cookie นี้ไปให้แอปอื่นบน host เดียวกัน (เช่น `/grafana/`) ถ้าไม่มี header นี้จะใช้ `/` ซึ่งก็ยังใช้งานได้
Traefik `StripPrefix` ส่ง header นี้ให้เองอยู่แล้ว ส่วน header ที่ค่าไม่ใช่ path ธรรมดาจะถูกเมิน

## API

| Method | Path | Body |
|---|---|---|
| POST | `/api/auth/login` · `/api/auth/logout` | `{"username","password"}` |
| GET | `/api/overview` | — (clusters, users, roles ที่ merge แล้ว) |
| POST | `/api/users/{u}/password` | `{"clusters":[...],"generate":true,"per_cluster":false}` หรือ `{"clusters":[...],"password":"..."}` |
| PUT | `/api/users/{u}` | `{"clusters":[...],"roles":[...],"full_name","email","enabled","create":true,"password"}` |
| POST | `/api/users/{u}/enable` \| `/disable` \| `/delete` | `{"clusters":[...]}` |
| PUT | `/api/roles/{r}` | `{"clusters":[...],"definition":{...}}` |
| POST | `/api/roles/{r}/delete` | `{"clusters":[...]}` |
| GET | `/api/apikeys` | — (keys ทุก cluster + `protected_ids`) |
| POST | `/api/apikeys/invalidate` | `{"cluster":"...","ids":[...]}` |
| GET | `/api/export/users.csv` · `roles.csv` · `apikeys.csv` | — (admin หรือ viewer) |

write endpoint ทุกตัวต้องเป็น `Content-Type: application/json` (กัน CSRF แบบ form post) , ต้องมี session cookie และ role `admin`

## Authentication

![login](docs/login.png)

```
1. ผู้ใช้กรอก username/password ของ Elasticsearch
2. esum เรียก GET /_security/_authenticate บน auth.cluster ด้วย credential นั้น (ไม่ใช่ service account)
3. ES ตอบ roles (รวม role ที่มาจาก role mapping ของ LDAP/AD)
4. มี role ใน admin_roles → admin | มีใน viewer_roles → viewer | ไม่มี → 403 ปฏิเสธ
5. ออก session cookie ที่ sign ด้วย HMAC-SHA256 (stateless — ไม่มี session store)
```

- password ของผู้ใช้ไม่ถูกเก็บ ใช้แค่ตอน login ครั้งเดียว
- `session_secret` ต้องเหมือนกันทุก replica (ไม่งั้น cookie ที่ออกจาก pod A จะใช้กับ pod B ไม่ได้); ถ้าไม่ตั้งระบบจะสุ่มให้ต่อ process และ warn
- สิทธิ์ถูกตรวจตอน login — ถ้าถอด role ออกจาก user ใน ES, session เดิมยังใช้ได้จนครบ `session_ttl` (default 30 นาที)
- ล็อกชั่วคราวหลัง login ผิด 5 ครั้ง / 5 นาที ต่อ (IP, username); ทุก login สำเร็จ/ล้มเหลวลง audit log
- `auth.users` (optional) = break-glass account เผื่อ auth cluster ล่ม
- ตัวอย่าง role สำหรับคนดูแล ที่ไม่อยากแจก `superuser`:
  `PUT /_security/role/esum_admin {"cluster":[]}` แล้วใส่ `esum_admin` ใน `admin_roles` (role นี้เป็นแค่ "ป้าย" ให้เว็บ — งานจริงทำด้วย service account)

## Security notes

- **ต้องวางหลัง TLS** (Ingress/Gateway) เสมอ — cookie จะตั้ง `Secure` อัตโนมัติเมื่อเป็น HTTPS / `X-Forwarded-Proto: https`
- ถ้าไม่ตั้งทั้ง `auth.cluster` และ `auth.users` เว็บจะเปิดโดยไม่ต้อง login (ทดสอบ local เท่านั้น) — จะมี warning ใน log
- Generated password ส่งกลับใน response ครั้งเดียว ไม่ถูกเขียน log; audit log มีแค่ว่าใครทำอะไรกับใคร
- `insecure_skip_verify` ใช้เฉพาะ non-prod; prod ให้ใช้ `ca_file` — มี warning ใน log ตอน start
- **`admin_roles` ที่ไม่ใช่ superuser** (เช่น `esum_admin`) ทำงานแบบ delegated admin: จัดการ user และ role ทั่วไปได้
  แต่ยกสิทธิ์ตัวเองหรือคนอื่นเป็น superuser ผ่านเครื่องมือไม่ได้ (ดูหัวข้อกันการยกสิทธิ์ด้านบน)
- **IP ของผู้ใช้** ใน audit log และ rate limit: ตั้ง `trusted_proxies` เป็น address ของ proxy หน้า esum
  (Istio sidecar: `127.0.0.0/8`) — X-Forwarded-For จะถูกเชื่อเฉพาะเมื่อมาจาก proxy เหล่านั้น
- Rate limit การ login: 5 ครั้งต่อ (IP, user) และ 20 ครั้งต่อ IP ใน 5 นาที
- Error ก่อน login ไม่แสดง hostname / IP ภายใน (รายละเอียดอยู่ใน audit log)
- ส่ง `Strict-Transport-Security` เมื่อเป็น HTTPS; logout ต้องเป็น JSON (กัน logout ข้ามเว็บ)
- ตัวอย่าง Istio (HTTPRoute, mTLS, AuthorizationPolicy, ServiceEntry) อยู่ที่ `deploy/istio.yaml`

## ทดสอบกับ Elasticsearch จริง

ทดสอบแล้วกับ ES **9.6.0** และ **8.15.3** (HTTPS + `ca_file`) และ **7.17.24** (security เปิด / ปิด) บน Basic license:
login (ผ่าน/ผิด password/ไม่มี role), reset password (ยืนยันด้วยการ login จริงด้วย password ใหม่และเก่า), แก้ roles (password เดิมยังใช้ได้),
disable/enable/create/delete, กัน create ทับ, protected user/role, self-protection, copy role 8.x → 7.x, DLS บน basic,
role ที่ถูก license ปิดหลัง trial หมด, reserved user, API keys (list / invalidate / feature ปิดบน 7.x), export CSV

```bash
# ตัวอย่างรัน ES จริงในเครื่องสำหรับทดสอบ
docker run -d --name es-dev -p 9201:9200 -e discovery.type=single-node \
  -e ELASTIC_PASSWORD=changeme-123 -e ES_JAVA_OPTS="-Xms512m -Xmx512m" elasticsearch:8.15.3
docker cp es-dev:/usr/share/elasticsearch/config/certs/http_ca.crt .   # ใช้เป็น ca_file
```

## Development

```bash
make test    # go vet + unit tests (ใช้ fake ES ผ่าน httptest ไม่ต้องมี cluster จริง)
make vuln                # govulncheck: ตรวจ CVE ของ Go stdlib และ dependency
make build               # bin/esum, เวอร์ชันมาจาก git tag (git describe)
./bin/esum -version      # esum v0.2.0 go1.27.5  (บอกด้วยว่า build ด้วย Go เวอร์ชันไหน)
```

เวอร์ชันที่รันอยู่แสดงใน log ตอน start (`"version"`), ที่ `GET /api/me` และมุมบนซ้ายของหน้าเว็บ
ประวัติการเปลี่ยนแปลงดูที่ [CHANGELOG.md](CHANGELOG.md)

## ใช้กับ Basic license (ฟรี / nonprod)

ทุก API ที่ระบบเรียก (native users, roles, `_authenticate`, `_license`) อยู่ใน Basic license แล้ว (ES ≥ 6.8 / 7.1) ข้อควรรู้:

| เรื่อง | บน Basic |
|---|---|
| Native users / roles / reset password | ✅ ใช้ได้ทั้งหมด |
| ES 7.x | security **ปิดเป็น default** → ต้องตั้ง `xpack.security.enabled: true` (+ TLS transport ถ้าเป็น multi-node) ไม่งั้น card cluster จะขึ้น error พร้อม hint |
| ES 8.x | security เปิดเป็น default |
| Role ที่ใช้ DLS/FLS (`query`, `field_security`) | ES **ปฏิเสธการสร้าง** (`current license is non-compliant for [field and document level security]`). ถ้า role ถูกสร้างไว้ตอนเป็น **trial** แล้ว trial หมดกลับเป็น basic → role ยังอยู่แต่ ES **ไม่เอามาใช้** (`transient_metadata.enabled=false`) user ไม่ได้สิทธิ์จาก role นั้นเลย; เว็บขึ้น badge `disabled by license` |
| API keys บน ES 7.x | ปิดอยู่ถ้า HTTP ไม่ได้เปิด TLS (`feature_not_enabled_exception`) → เปิด `xpack.security.http.ssl.enabled` หรือ `xpack.security.authc.api_key.enabled: true`; ES 8.x เปิดให้แล้ว |
| Login ผ่าน LDAP/AD/SAML (role mapping) | ❌ ต้องใช้ paid license — บน Basic ให้ login ด้วย native user ที่เป็น `superuser` หรือมี role ใน `admin_roles` |
| ES audit log (`xpack.security.audit`) | ❌ paid → ใช้ audit log ของ esum (stdout) แทน |

## ขอบเขต / ข้อจำกัด

- จัดการเฉพาะ **native realm** (users ใน `.security` index) — user จาก LDAP/AD/SAML/file realm ไม่แสดง; role mapping ยังไม่รองรับ
- ไม่มี bulk import (CSV) และไม่มี approval workflow (maker-checker) — ถ้าต้องการ ทำเป็น phase ถัดไปได้
- สร้าง API key แทน user อื่นยังไม่รองรับ (ต้องใช้ grant API พร้อม password ของเจ้าของ key) — ตอนนี้ดู / invalidate ได้
- Native realm ของ ES ไม่มี password expiry — policy ของ tool นี้ตรวจได้แค่ตอนตั้ง password
