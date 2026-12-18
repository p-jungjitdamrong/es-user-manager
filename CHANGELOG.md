# Changelog

รูปแบบอิง [Keep a Changelog](https://keepachangelog.com/) และใช้ [Semantic Versioning](https://semver.org/)
ระหว่าง `0.x` รูปแบบ `config.yaml` และ API อาจเปลี่ยนได้ใน minor version (จะระบุไว้ในหัวข้อ **Breaking**)

## [0.1.1] - 2026-12-18

Security release: แนะนำให้ทุกคนที่ใช้ v0.1.0 อัปเกรด ไม่มีการเปลี่ยน config และ API ฝั่ง server ยังเหมือนเดิม

### Security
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

### Fixed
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

[0.1.1]: https://github.com/p-jungjitdamrong/es-user-manager/releases/tag/v0.1.1
[0.1.0]: https://github.com/p-jungjitdamrong/es-user-manager/releases/tag/v0.1.0
