# 🛡️ Inter-Agent Zero-Trust Information Security Layer (`computer_security`)

Çoklu yapay zeka ajanları (**Multi-Agent Systems**) arasındaki iletişimi, veri paylaşımını, dış web araştırmasını, dosya erişimini ve kritik aksiyonları **Zero-Trust (Sıfır Güven)** ilkeleriyle koruyan, **50–100+ ajan** ölçeğinde çalışan, **Docker/CUDA vLLM (`Qwen3.5-4B-AWQ-4bit`)** destekli ve açık temalı **Vite HITL Web Konsolu** içeren uçtan uca bilgi güvenliği platformu.

---

## 🏗️ Genel Mimari ve 6 Kapılı Güvenlik Boru Hattı

Ajanlar arasındaki her mesaj merkezi **`InterAgentSecurityBroker`** üzerinden 6 ardışık güvenlik kapısından geçer:

```mermaid
flowchart LR
    A["Gönderici Ajan<br/>(Ed25519 + X25519)"] -->|"SecureEnvelope + Field E2EE"| G0["0. JSON Guard &<br/>Karantina CRL"]
    G0 --> G1["1. Kripto, Replay<br/>& Rate Limit"]
    G1 --> G2["2. PAB + ABAC +<br/>ReBAC + JIT Token"]
    G2 --> G3["3. Prompt Injection<br/>& DLP Maskeleme"]
    G3 --> G4["4. HITL İnsan<br/>Onay Kapısı"]
    G4 --> G5["5. Sınır Sarma &<br/>SHA-256 Audit"]
    G5 -->|"<<<PEER_AGENT_DATA>>>"| B["Alıcı Ajan"]
```

### Temel Güvenlik Katmanları
| Katman | Modül | Sağladığı Korumalar |
| :--- | :--- | :--- |
| **0. JSON Güvenliği & Karantina CRL** | `src/json-guard.ts`<br/>`src/access-control.ts` | OWASP Prototype Pollution (`__proto__`, `constructor`, `prototype`), boyut (`64 KB`) & derinlik (`maxDepth: 10`) koruması, sıkı şema doğrulama ve 2 ihlalde yalnızca sorunlu ajanı izole eden **Otomatik Karantina (CRL)**. |
| **1. Kriptografi & Replay** | `src/crypto-layer.ts` | **Ed25519** dijital imza, $O(N)$ ölçekli **X25519 ECDH + HKDF-SHA256**, **AES-256-GCM** (`12B IV`, açık `16B authTagLength`, AAD), broker-kör **Alan Bazlı E2EE (`JWE-Style`)**, `ReplayGuard` (nonce + ±60s pencere) ve `timingSafeEqual`. |
| **2. Yayılım (Blast-Radius) Koruması** | `src/policy-engine.ts`<br/>`src/access-control.ts` | Default-Deny RBAC + **PAB** (`allowedTenants` sert sınırı) + **ABAC** (Tenant/Departman izolasyonu) + **ReBAC** (geçici `taskId` grafiği) + **JIT Capability Token** (kısa ömürlü Ed25519 imzalı yetki jetonu) + Sliding-Window `AgentRateLimiter`. |
| **3. İçerik Güvenliği & DLP** | `src/content-inspector.ts` | Ajanlar arası Prompt Injection & RCE tespiti, otomatik gizli veri maskeleme (API key, GitHub/AWS token, JWT, Private Key, e-posta, TR IBAN) ve rastgele ID'li `<<<PEER_AGENT_DATA>>>` sınır sarmalama. |
| **4. Korumalı Araç Sınırları** | `src/tools/workspace-fs.ts`<br/>`src/tools/web-guard.ts` | **WorkspaceFileSandbox** (path traversal, symlink escape, `.env`/`.key`/`.git` engeli, HITL onaylı yazma) ve **5 Katmanlı WebGuard** (dinamik çoklu kaynak canlı web araması, SSRF/DNS-rebinding engeli, HTML yorum enjeksiyonu tespiti, `official`/`community`/`untrusted` güven derecelendirmesi). |
| **5. HITL Onay & Değiştirilemez Audit** | `src/hitl-gate.ts`<br/>`src/audit-ledger.ts` | Kritik aksiyonlarda `async/await` duraklatma + fail-safe timeout otomatik red; tüm alanları kapsayan, eşzamanlı yazıma güvenli (`writeQueue`) ve yeniden başlatmaya dayanıklı **SHA-256 hash zincirli JSONL Audit Ledger**. |

---

## 🤖 12 Rollü Ajan Taksonomisi, Dinamik Geçici (Ephemeral) Subagent & Otomatik Router

Sistem 3 mimari düzlemde **12 uzman rol şablonu** (`src/agents/blueprints.ts`, `src/agents/prompts.ts`) ve 3 otomatik izole alan (`tenant-engineering`, `tenant-finance`, `tenant-secops`) kullanır:

- **Orkestrasyon Düzlemi**: `planner`, `router` *(kullanıcı görevine göre izole alanı arka planda otomatik kilitler)*, `coordinator`
- **İzole Yürütme & Algılama**: `researcher` *(canlı çoklu kaynak WebGuard)*, `coder` *(salt-okunur + E2EE yama önerisi)*, `sandbox_executor` *(ReBAC + JIT + HITL zorunlu)*, `tool_broker`
- **Doğrulama, Güvenlik & Bellek**: `analyst`, `verifier` *(Maker-Checker)*, `memory_custodian`, `dlp_auditor`, `watchdog`

### Dinamik Geçici (Ephemeral) Subagent Yaşam Döngüsü
- **Sıfır Boşta Ajan**: Önden sabit ajan havuzu tutulmaz; her görev geldiğinde yalnızca gereken alt görevler kadar **tek kullanımlık Ed25519 + X25519 anahtarlı** geçici subagent doğurulur (`spawnEphemeralAgent`).
- **Fork-Bomb Koruması**: `MAX_SPAWN_DEPTH=1` (subagent yeni subagent doğuramaz) ve `MAX_CONCURRENT_SUBAGENTS=16` sınırları zorlanır.
- **Otomatik İmha (Teardown)**: Görev bittiğinde veya hata aldığında tüm geçici ajanların anahtarları, broker kayıtları (`unregisterAgent`) ve ReBAC izinleri anında iptal edilir (`Zero Cross-Task Contamination`).

Tüm roller, vLLM KV-cache paylaşımını optimize etmek için ortak İngilizce `SHARED_ZERO_TRUST_PREAMBLE` ön ekiyle başlar ve kullanıcıya dönen yanıtları kullanıcının dilinde üretir.

---

## 📁 Proje Dizin Yapısı

```text
computer_security/
├── .env.example                 # Ortam değişkeni şablonu (mock / ollama / vllm / openai)
├── docker-compose.yml           # CUDA vLLM v0.32.0 (Qwen3.5-4B-AWQ-4bit) + opsiyonel broker
├── Dockerfile                   # Node 24 Alpine broker imajı
├── package.json                 # CLI script'leri (demo, fleet, task, server, typecheck, test)
├── tsconfig.json                # NodeNext strict TypeScript yapılandırması
├── scripts/
│   ├── setup-wsl-vllm.sh        # Saf WSL2 Ubuntu için vLLM 0.32.0 (cu129) kurulum scripti
│   └── start-vllm-wsl.sh        # WSL2 için RTX 4060 8 GB ayarlı vLLM başlatıcı
├── src/
│   ├── types.ts                 # Zarf, kimlik, politika, HITL ve denetim tipleri
│   ├── json-guard.ts            # OWASP Prototype Pollution, boyut/derinlik & şema kalkanı
│   ├── crypto-layer.ts          # Ed25519, X25519/HKDF, AES-256-GCM (16B tag), Field E2EE, ReplayGuard
│   ├── access-control.ts        # ReBAC TaskGraphStore, JIT CapabilityTokenAuthority, QuarantineManager
│   ├── policy-engine.ts         # PAB + ABAC + RBAC PolicyEngine & AgentRateLimiter
│   ├── content-inspector.ts     # Prompt Injection tespiti, DLP maskeleme, sınır sarmalama
│   ├── hitl-gate.ts             # EventEmitter + async/await HITL onay kapısı
│   ├── audit-ledger.ts          # Atomik, restart-safe SHA-256 hash zincirli JSONL defteri
│   ├── security-broker.ts       # Tüm katmanları birleştiren merkezi InterAgentSecurityBroker
│   ├── llm/adapter.ts           # Mock, Ollama ve OpenAI/vLLM uyumlu LLM adaptörleri + ConcurrencyPool
│   ├── agents/
│   │   ├── prompts.ts           # 12 rol için yapılandırılmış Zero-Trust sistem promptları
│   │   ├── blueprints.ts        # 12 rol şablonu ve 11 Zero-Trust politika kuralı
│   │   ├── agent-runtime.ts     # Ed25519 + X25519 kimlikli otonom ajan sınıfı
│   │   └── fleet-manager.ts     # 50-100+ ajan üretici ve eşzamanlı güvenlik dalga yöneticisi
│   ├── orchestrator/
│   │   └── task-engine.ts       # Paralel DAG görev motoru (Planner -> Subagents -> Verifier -> HITL)
│   ├── tools/
│   │   ├── workspace-fs.ts      # Path-jail + secret blocklist + HITL onaylı dosya kum havuzu
│   │   └── web-guard.ts         # Dinamik çoklu kaynak arama + 5 katmanlı SSRF/Injection kalkanı
│   ├── server.ts                # HTTP + Canlı SSE HITL & Görev API sunucusu (:4100)
│   ├── demo.ts                  # 3 ajan / 7 senaryolu CLI demo
│   ├── fleet-demo.ts            # 100 ajan / 12 rol / 3 tenant stres ve güvenlik simülasyonu
│   └── task-demo.ts             # Paralel DAG görev motoru CLI demosu
├── test/
│   └── security-layer.test.ts   # 8 kapsamlı birim ve ölçek test paketi
└── web-ui/                      # Açık temalı Vite + React + TypeScript Güvenlik & Onay Paneli (:5173)
```

---

## ⚙️ Kurulum ve Yapılandırma

### Gereksinimler
- **Node.js 22.18+ veya 24+** (native TypeScript ve `--env-file-if-exists` desteği)
- *(Opsiyonel – gerçek yerel GPU LLM için)* **Docker Desktop (WSL2)** + **NVIDIA CUDA GPU** (ör. RTX 4060 8 GB)

### 1. Bağımlılıkları Kur
```powershell
# Ana proje (sadece @types/node ve typescript devDependencies)
npm install

# Web arayüzü (Vite + React)
npm --prefix web-ui install
```

### 2. Ortam Dosyasını Hazırla
`.env.example` dosyasını `.env` olarak kopyala ve kullanmak istediğin LLM sağlayıcısını seç:
- **`LLM_PROVIDER=mock`**: API anahtarı veya GPU olmadan anında tüm güvenlik testlerini çalıştırır.
- **`LLM_PROVIDER=vllm`**: Yerel Docker/WSL2 CUDA **vLLM (`cyankiwi/Qwen3.5-4B-AWQ-4bit`)** motoruna bağlanır.
- **`LLM_PROVIDER=ollama`**: Yerel Ollama (`http://127.0.0.1:11434`) sunucusuna bağlanır.
- **`LLM_PROVIDER=openai`**: OpenAI / OpenRouter / Gemini OpenAI-uyumlu API'ye bağlanır.

---

## 🚀 Çalıştırma Rehberi

### A) Gerçek GPU LLM (Docker + vLLM `Qwen3.5-4B-AWQ-4bit`) Başlatma
Docker Desktop açıkken:
```powershell
docker compose up -d vllm
docker compose logs -f vllm
```
Model dosyaları `.env` içindeki `HF_CACHE_DIR` (`E:/AI_Models`) konumuna indirilir ve `http://127.0.0.1:8000/v1` adresi hazır olduğunda `.env` içinde `LLM_PROVIDER=vllm` ile otomatik bağlanır.

### B) Web Arayüzünü Başlatma (2 Terminal)
```powershell
# Terminal 1 — Güvenlik Broker & HITL API Sunucusu (:4100)
npm run server

# Terminal 2 — Açık Temalı Vite Web Konsolu (:5173)
npm --prefix web-ui run dev
```
Tarayıcıdan `http://localhost:5173` adresini aç:
- **Sohbet & Görev Yönetimi**: Doğrudan görev veya araştırma sorusu yaz (ör. *"Tailwind CSS son sürümünü araştır"* veya *"Auth modülündeki SQL injection açığını düzelt ve production ortamına deploy et"*).
- **Aktif Ajanlar**: Hangi rollerin canlı çalıştığını, onay beklediğini veya karantinada olduğunu izle.
- **Onay Bekleyenler (HITL)**: Kritik dağıtım/yazma taleplerini **Onayla** veya **Reddet**.
- **Güvenlik Testleri & Karantina**: Normal Mesaj, DLP Maskeleme, Prompt Injection, Cross-Tenant, Yatay Hareket ve Onay Testi butonlarıyla canlı saldırı simülasyonu yap; karantinaya düşen ajanı **Serbest Bırak**.
- **Denetim Kayıtları**: SHA-256 hash zincirini incele ve üstteki **Doğrula** butonuyla bütünlüğü test et.

### C) CLI Komutları & Otomatik Testler
```powershell
# Tüm birim ve ölçek testlerini çalıştır (8/8 test)
npm test

# TypeScript tip denetimi (0 hata)
npm run typecheck

# 100 ajan · 12 rol · 3 tenant eşzamanlı güvenlik simülasyonu
npm run fleet

# CLI'dan paralel DAG görevi çalıştır
npm run task "Auth modülünü denetle, SQL injection açığını kapat ve yayınla"

# 3 ajanlı temel kripto/politika/HITL demosu
npm run demo
```

---

## ✅ Test Kapsamı (`npm test` — 9/9)
1. Ed25519 dijital imza + AES-256-GCM (`16B tag`, AAD) şifreleme ve kurcalama tespiti
2. Replay saldırısı, Prompt Injection, yetki/hassasiyet ihlali ve DLP secret/e-posta maskeleme
3. HITL zaman aşımı (fail-safe auto-deny) ve Sliding-Window Rate Limiting
4. Yeniden başlatmaya dayanıklı (restart-safe) SHA-256 Audit Ledger zinciri ve satır bazlı kurcalama tespiti
5. **100 eşzamanlı ajan / 12 rol / 3 tenant**: $O(N)$ X25519 ECDH, PAB, ABAC, ReBAC, JIT Token ve tekil ajan karantinası (sağlıklı eş-rol ajanının etkilenmemesi)
6. OWASP JSON Prototype Pollution / derinlik DoS / boyut sınırı + broker-kör Alan Bazlı E2EE + Paralel DAG yürütme
7. `WorkspaceFileSandbox`: path traversal, `.env`/`.key` engeli ve HITL onaylı/redli dosya yazma
8. `WebGuard`: SSRF (`file://`, `localhost`, `127.0.0.1`, `169.254.169.254`, `192.168.x`), gizli HTML yorumu Indirect Prompt Injection engeli ve `<<<EXTERNAL_WEB_DATA>>>` sınır sarmalama
9. **Dinamik Geçici (Ephemeral) Subagent**: `0` ajandan başlayarak ihtiyaca göre üretim, `MAX_SPAWN_DEPTH` fork-bomb engeli ve görev bitiminde tüm anahtarların otomatik imhası (`0` kalan ajan)
