# Changelog

รูปแบบอิง [Keep a Changelog](https://keepachangelog.com/) และใช้ [Semantic Versioning](https://semver.org/)
ระหว่าง `0.x` รูปแบบ `config.yaml` และ API อาจเปลี่ยนได้ใน minor version (จะระบุไว้ในหัวข้อ **Breaking**)

## [0.2.0] - 2026-12-18

แก้ช่องโหว่ความปลอดภัย และหน้าเว็บออกแบบใหม่ทั้งหมด แนะนำให้ทุกคนที่ใช้ v0.1.0 อัปเกรด
config เดิมใช้ได้ทันที (`trusted_proxies` เป็น option) และ API เหมือนเดิม
(v0.1.1 ไม่ได้ออกจริง: ทุกอย่างที่เตรียมไว้สำหรับ v0.1.1 รวมอยู่ในเวอร์ชันนี้)

**สิ่งที่เปลี่ยนพฤติกรรม:**
- admin ที่ไม่ใช่ superuser จะทำบางอย่างที่เคยทำได้ไม่ได้แล้ว (ดูข้อแรกใน Security)
- session ที่ login ไว้จาก v0.1.0 ต้อง login ใหม่หนึ่งครั้งหลังอัปเกรด
- built-in roles ถูกซ่อนจากตัวเลือก role โดยค่าเริ่มต้น (เปิดได้ใน Settings)

### Security
- **แก้ช่องโหว่ยกสิทธิ์ (privilege escalation):** ใน v0.1.0 admin ที่ไม่ใช่ superuser (เช่น `esum_admin`) ใช้
  service account ของเครื่องมือ (`manage_security`) สร้าง role `cluster: all` / `run_as`, มอบให้ user ใหม่,
  แก้ admin role ของตัวเอง หรือ reset password ของ user ที่เป็น superuser ได้ — ยืนยันแล้วบน ES 9.6.0
  ตอนนี้ admin ที่ไม่ใช่ superuser สร้าง/แก้/ลบ/มอบ role ที่ privileged ไม่ได้ (ตรวจจาก definition จริง),
  แก้ role ที่ใช้ login เข้า esum ไม่ได้, มอบ admin role ไม่ได้ และแก้ user ที่ถือ role เหล่านี้ไม่ได้
  ปรับรายการได้ที่ `protection.dangerous_cluster_privileges`
- Session ถูกตรวจซ้ำกับ auth cluster ก่อนทุกการแก้ไข: user ที่ถูก disable / ลบ / ถอด admin role ใช้ต่อไม่ได้ทันที
  (session จาก v0.1.0 ต้อง login ใหม่หนึ่งครั้ง)
- `trusted_proxies`: ใช้ IP จริงของผู้ใช้จาก X-Forwarded-For เฉพาะเมื่อมาจาก proxy ที่เชื่อถือ
  ทั้งใน audit log และ rate limit — เดิมหลัง ingress/Istio ทุกคนเป็น IP เดียวกัน คนเดียวล็อก user ของทุกคนได้
- Rate limit การ login เพิ่มเพดานต่อ IP (กัน password spraying) และจำกัดขนาดหน่วยความจำ
- Error ตอน login เมื่อ auth cluster ล่ม ไม่แสดง hostname / IP ภายในให้คนที่ยังไม่ login เห็น
- Logout ต้องเป็น JSON, ส่ง HSTS เมื่อเป็น HTTPS, warning เมื่อใช้ `insecure_skip_verify`
- `deploy/k8s.yaml`: `automountServiceAccountToken: false`; เพิ่ม `deploy/istio.yaml`
- Build ด้วย Go 1.27.5 (เดิม 1.24.7 ซึ่งหมด support แล้ว) ปิดช่องโหว่ของ Go standard library ทั้งหมดที่ govulncheck พบ
  รวมถึง CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053
- เพิ่ม `make vuln` สำหรับรัน govulncheck
- Dockerfile ใช้ `golang:1.27-alpine` ให้ได้ patch ล่าสุดของ Go 1.27 ทุกครั้งที่ build และ `make docker` ใช้ `--pull`
  ส่วน `go.mod` กำหนดขั้นต่ำไว้ที่ 1.27.5
- `esum -version` และ log ตอน start แสดงเวอร์ชัน Go ที่ใช้ build

### Changed
- หน้าเว็บเรียก API แบบ relative (`api/...` แทน `/api/...`) วางหลัง reverse proxy แบบ sub-path เช่น `/esum/` ได้
  ดูตัวอย่าง nginx และ ingress ใน README
- Session cookie ผูก `Path` ตาม `X-Forwarded-Prefix` จาก reverse proxy (เช่น `/esum`) แทน `/` เสมอ
  cookie จึงไม่ถูกส่งไปแอปอื่นบน host เดียวกัน; logout ลบ cookie แบบเก่าที่ `/` ให้ด้วย
- ทดสอบกับ Elasticsearch **9.6.0** แล้ว (login, reset password, enable/disable, create/delete, copy role ที่มี
  `description` / `remote_indices`, API keys, CSV) และเพิ่ม 9.6.0 ใน `make integration`

- **หน้าเว็บออกแบบใหม่ทั้งหมด** (ฟีเจอร์และ API เหมือนเดิม):
  - ตาราง users / roles เป็น access matrix: ช่องลายขีด = ไม่มีใน cluster นั้น, ช่องเทา = cluster ติดต่อไม่ได้,
    role ขีดฆ่า = account ถูก disable; หัวคอลัมน์มีแถบสีบอกสถานะ cluster
  - สถานะ cluster ย้ายไปแถบซ้าย (บนมือถือเป็นแถบเลื่อนแนวนอน)
  - รายละเอียด user / role และ wizard เปิดเป็น drawer ด้านขวา; ส่วนลบมีขอบแดงแยกชัด
  - สีม่วงใช้กับสิ่งที่ถูก protect เท่านั้น; bulk action เป็นแถบลอยด้านล่าง
  - สถานะ user ต่อ cluster เป็น switch เปิด/ปิด (ปิดต้องยืนยันก่อน, ถ้า API ล้มเหลว switch กลับค่าเดิม)
  - เลือก roles เป็น tag ค้นหาได้ (ชื่อ role หรือ index pattern) แสดงเฉพาะ role ที่มีใน cluster นั้น, role ที่มอบไม่ได้กดไม่ได้,
    role ที่ไม่มีใน cluster ขึ้นเป็น tag เส้นประสีส้ม; ใช้คีย์บอร์ดได้ครบ (↑↓ Enter Backspace Esc)
  - หน้า **Settings** (เก็บในเบราว์เซอร์): ซ่อน/แสดง built-in roles ในตัวเลือก role, wizard และแท็บ Roles
    ค่าเริ่มต้นคือซ่อน; role ที่ user ถืออยู่แล้วยังแสดงเป็น tag และพิมพ์ชื่อเต็มเพื่อมอบได้
  - Wizard สร้าง user เลือก roles **แยกต่อ cluster** เป็น tag (ค้นหาเฉพาะ role ที่มีใน cluster นั้น) พร้อมปุ่ม
    "ใช้ชุดนี้กับทุก cluster"; หน้าสรุปแสดง roles ต่อ cluster และใช้ password เดียวกันทุก cluster
  - เปิดแถวในตารางด้วยคีย์บอร์ด (Tab + Enter) ได้, รองรับ dark mode, จอมือถือ และ reduced motion
  - ใช้ฟอนต์ในเครื่องเท่านั้น (CSP ไม่อนุญาตฟอนต์ภายนอก)

### Fixed
- หน้า user บนจอแคบ: ป้ายสถานะชนกับปุ่ม Disable และตารางล้นขอบจนมองไม่เห็นช่อง roles / ปุ่ม Save roles
  (บนมือถือแสดงเป็นการ์ดต่อ cluster, full name และ email ย้ายไปใต้ชื่อ cluster)
- เปิดหน้าเว็บครั้งแรกขึ้นข้อความ "session หมดอายุ" ทั้งที่ยังไม่เคย login
- ช่อง preview ของ Sync roles แสดง `[object HTMLSpanElement]` แทนรายการ role ที่จะเพิ่ม/ลบ

## [0.1.0] - 2026-12-18

Release แรก: ใช้จัดการ native user และ role ของหลาย Elasticsearch cluster จากหน้าเว็บเดียว
ทำงานแบบ stateless ไม่มี database ออกแบบสำหรับ nonprod ที่ใช้ Basic license

### Added
- **ภาพรวมหลาย cluster:** ดึง user และ role จากทุก cluster พร้อมกัน แสดงว่า user แต่ละคนเข้า cluster ไหนได้ด้วย role อะไร
  และเตือนเมื่อ role ไม่ตรงกันระหว่าง cluster; ถ้า cluster ไหนล่ม ส่วนที่เหลือยังใช้งานได้
- **Login ด้วย user ของ Elasticsearch:** อ้างอิง cluster ที่กำหนดเป็น auth cluster ต้องมี `superuser` หรือ role ที่ตั้งไว้
  (`admin_roles` / `viewer_roles`); มี break-glass local user, session cookie แบบ HMAC และ rate limit การ login
- **จัดการ user:** wizard สร้าง user 4 ขั้น (ไม่เขียนทับ user เดิม), แก้ role แยกราย cluster, reset password
  (generate หรือกำหนดเอง ใช้รหัสเดียวกันทุก cluster ได้), enable / disable / delete
- **Offboarding และ bulk action:** disable หรือ delete user ทุก cluster ในครั้งเดียว, เลือกหลาย user พร้อมกัน
  (ลบต้องพิมพ์ยืนยัน `DELETE N`)
- **Sync role:** ทำให้ role ของ user เหมือนกันทุก cluster พร้อม preview ก่อนกด, copy role ข้าม cluster และดู diff ของ role definition
- **API keys:** ดู key ทุก cluster พร้อมสถานะ (ไม่มีวันหมดอายุ / ใกล้หมดอายุ) และ invalidate ได้
- **Password policy:** ความยาวขั้นต่ำ, ชนิดตัวอักษร, ห้ามมี username, คำต้องห้าม; ตรวจที่ server และแสดง checklist สดในหน้าเว็บ
- **การป้องกัน:** user และ role ที่ห้ามแตะ (ค่าเริ่มต้น `elastic`, service account ของแต่ละ cluster, `superuser`),
  ห้ามแก้สิทธิ์หรือ disable ตัวเอง, ห้าม invalidate API key ที่ระบบนี้ใช้เอง
- **Export CSV สำหรับ access review:** users, roles, apikeys พร้อม `generated_at` / `generated_by`, แถว `ERROR`
  เมื่อ cluster อ่านไม่ได้, กัน formula injection และเปิดภาษาไทยใน Excel ได้ถูกต้อง
- **รองรับ Basic license:** แสดง license ของแต่ละ cluster และ role ที่ถูกปิดเพราะ license (เช่น DLS หลัง trial หมด)
- **Audit log:** ทุก action เขียนเป็น JSON ออก stdout
- **Deploy:** Dockerfile (distroless nonroot), ตัวอย่าง Kubernetes manifest และ role สำหรับ service account
- **Version:** `esum -version`, เวอร์ชันใน log ตอน start, `GET /api/me` และหน้าเว็บ

### Tested
- Unit test ด้วย fake Elasticsearch (`make test`)
- Integration test กับ Elasticsearch จริง 8.15.3 (HTTPS) และ 7.17.24 (`make integration`)

### Known limitations
- ES 7.x ที่ไม่เปิด TLS บน HTTP จะปิด API key ไว้ แท็บ API keys จะแสดง error ของ cluster นั้นพร้อมวิธีแก้
- จัดการเฉพาะ native realm (ไม่รวม LDAP / AD / SAML)

[0.2.0]: https://github.com/p-jungjitdamrong/es-user-manager/releases/tag/v0.2.0
[0.1.0]: https://github.com/p-jungjitdamrong/es-user-manager/releases/tag/v0.1.0
