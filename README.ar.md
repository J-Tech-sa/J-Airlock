<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/assets/logo-cyan-rev.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/assets/logo-cyan.png">
    <img alt="J-Tech — J-Airlock" src="brand/assets/logo-cyan.png" width="120">
  </picture>
</p>

<h1 align="center">J-Airlock</h1>

<p align="center">
  <strong>بوابة عمليات الذكاء الاصطناعي السيادية ثنائية الاتجاه بترخيص Apache-2.0 مع وكيل أدوات قابل للتراجع وسلسلة تدقيق ما بعد الكم</strong><br>
  خروج شبكي افتراضي <code>0.0 B</code> · كلفة استضافة <code>$0.00</code> · تنفيذ محلي بأمر واحد على CPU · توقيع <code>Ed25519 + ML-DSA-65</code>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="brand/assets/badge-license.svg" height="20"></a>
  <a href="package.json"><img alt="Node.js >= 22.18" src="brand/assets/badge-node.svg" height="20"></a>
  <a href="tsconfig.base.json"><img alt="TypeScript Strict ESM" src="brand/assets/badge-typescript.svg" height="20"></a>
  <a href="packages/airlock/package.json"><img alt="Packages: 3 v1.1.0" src="brand/assets/badge-packages.svg" height="20"></a>
  <a href="SECURITY.md"><img alt="WAN Egress: 0.0 B" src="brand/assets/badge-wan.svg" height="20"></a>
  <br>
  <a href="README.md">English</a> · <strong>العربية</strong> · <a href="https://github.com/J-Tech-sa/J-Airlock">GitHub</a> · <a href="https://github.com/J-Tech-sa/J-Airlock/discussions">المناقشات</a> · <a href="https://starify.thej.sa/">الموقع الرسمي</a>
</p>

---

<div dir="rtl">

## المحتويات

- [1. البدء السريع وتجربة 10 ثوانٍ](#1-البدء-السريع-وتجربة-10-ثوانٍ)
  - [1.1 التشغيل عبر npx وpnpm dlx والتثبيت الخفيف على CPU](#11-التشغيل-عبر-npx-وpnpm-dlx-والتثبيت-الخفيف-على-cpu)
  - [1.2 البناء والتشغيل من الشيفرة المصدرية](#12-البناء-والتشغيل-من-الشيفرة-المصدرية)
  - [1.3 مثال سريع لحزمة TypeScript SDK](#13-مثال-سريع-لحزمة-typescript-sdk)
- [2. إعدادات عملاء MCP الجاهزة للنسخ](#2-إعدادات-عملاء-mcp-الجاهزة-للنسخ)
  - [2.1 Claude Desktop](#21-claude-desktop)
  - [2.2 Claude Code](#22-claude-code)
  - [2.3 Cursor](#23-cursor)
- [3. لماذا J-Airlock](#3-لماذا-j-airlock)
  - [3.1 نطاق الاستخدام ومتى لا تستخدم J-Airlock](#31-نطاق-الاستخدام-ومتى-لا-تستخدم-j-airlock)
- [4. البنية المعمارية وهيكل الحزم الثلاث](#4-البنية-المعمارية-وهيكل-الحزم-الثلاث)
- [5. المخططات المرجعية القابلة للتشغيل](#5-المخططات-المرجعية-القابلة-للتشغيل)
- [6. نتائج القياسات المعتمدة والحدود الصريحة](#6-نتائج-القياسات-المعتمدة-والحدود-الصريحة)
- [7. الأدلة والوثائق ومنظومة J-Tech](#7-الأدلة-والوثائق-ومنظومة-j-tech)
- [8. الأمن والخصوصية وترخيص Apache-2.0](#8-الأمن-والخصوصية-وترخيص-apache-20)

---

> **إصدار `v1.1.0`:** ثلاث حزم متكاملة بترخيص `Apache-2.0` على [`https://github.com/J-Tech-sa/J-Airlock`](https://github.com/J-Tech-sa/J-Airlock) — **`@j-tech-sa/airlock`** (`9` مسارات تصدير فرعية دون `@j-tech-sa/taac-ui`) و**`@j-tech-sa/airlock-ui`** (وحدة تحكم محلية ثنائية اللغة بـ Strict CSP) و**`@j-tech-sa/airlock-cli`** (أداتا `j-airlock` و`airlock` مع `10` أوامر) · **الجديد في `v1.1.0`:** خطاف اختياري لتصنيف البيانات والاحتفاظ **NDMO** (`--ndmo-classification` و`--retention-days` مع أولوية `403 ERR_NDMO_CLASSIFICATION_DENIED` قبل `503`)، وتمرير مصدر قواعد `J-Sigma v1.1.0`، وطقم حاويات معزول ومحصّن ([`Dockerfile`](Dockerfile) و[`docker-compose.airgap.yml`](docker-compose.airgap.yml) دون إضافة أي اعتماديات تشغيل)، واجتياز **`106/106`** اختباراً (`19` مجموعة / `25` ملف `.test.ts`) · **تتطلب Node.js `>= 22.18.0`** و**`pnpm >= 10.0.0`** · **الوضع الافتراضي:** `0.0 B` خروج شبكي خارجي، `0.0 MiB` من ذاكرة GPU، تحميل كسول لوحدة `node:sqlite`، وضوابط **المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL Article 29)** و**NCA ECC-2:2024** والتحقق الهيكلي من **وسوم ZATCA Phase-2 Tags `1..9`** (`structuralPreCheckOnly: true`).

## 1. البدء السريع وتجربة 10 ثوانٍ

### 1.1 التشغيل عبر npx وpnpm dlx والتثبيت الخفيف على CPU

شغّل العرض التجريبي غير المتصل (إخفاء البيانات الشخصية، رفض السياسات، قفل انحراف السعر `409`، التراجع بترتيب `LIFO`، وحزمة الإثبات الموقّعة بـ `Ed25519 + ML-DSA-65`) أو افحص بيئة التشغيل دون تشغيل نصوص التثبيت:

<div dir="ltr">

```bash
# 1. عرض تجريبي غير متصل وفحص جاهزية البيئة بأمر واحد
npx --yes --ignore-scripts @j-tech-sa/airlock-cli demo --json
pnpm dlx @j-tech-sa/airlock-cli doctor --json

# 2. تشغيل وحدة التحكم المحلية ثنائية اللغة (127.0.0.1 فقط)
pnpm dlx @j-tech-sa/airlock-cli ui --host 127.0.0.1 --port 4480

# 3. تثبيت خفيف على CPU دون DuckDB (~93 MB) أو محرك CUDA الاختياري
npm install --omit=optional --ignore-scripts @j-tech-sa/airlock-cli
pnpm add --no-optional --ignore-scripts @j-tech-sa/airlock-cli
```

</div>

عند التثبيت بخيار `--omit=optional` أو `--no-optional` تبقى أوامر `demo` و`doctor` و`wrap-openapi` و`report` و`audit-verify` و`rewind` و`export-siem` و`proxy` و`ui` عاملة بالكامل عبر `node:sqlite` الكسول (`0.0 MiB` VRAM)، بينما يفشل `j-airlock replay` بأمان عبر الرمز `ERR_SIGMA_DUCKDB_UNAVAILABLE`.

### 1.2 البناء والتشغيل من الشيفرة المصدرية

استنسخ المستودع وثبّت الاعتماديات المقفلة مع تعطيل نصوص التثبيت، ثم ابنِ الحزم الثلاث وشغّل الاختبارات:

<div dir="ltr">

```bash
git clone https://github.com/J-Tech-sa/J-Airlock.git
cd J-Airlock
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build
pnpm run typecheck
pnpm run test

node packages/airlock-cli/dist/cli-bin.js demo --json
node packages/airlock-cli/dist/cli-bin.js doctor --strict --json
```

</div>

### 1.3 مثال سريع لحزمة TypeScript SDK

ادمج حارس الخروج (**الباب 1**) وملفات سياسات الخليج وتصريف قواعد `ocsf-agent-v1` مباشرةً عبر المسارات الفرعية الـ `9` في `@j-tech-sa/airlock`:

<div dir="ltr">

```typescript
import { createDoor1EgressAirlock } from '@j-tech-sa/airlock/egress';
import { createGccAirlockPolicyProfile } from '@j-tech-sa/airlock/policy';
import { exportAirlockSigmaPack } from '@j-tech-sa/airlock/recorder';

// 1. بوابة الخروج Door 1 معطّلة افتراضياً (0.0 B WAN egress)
const door1 = createDoor1EgressAirlock({
  config: { profile: 'saudi-sme' },
});
console.log({ masterEnabled: door1.toggleStore.getSnapshot().masterEnabled });

// 2. إنشاء ملف السياسة الخليجية saudi-sme (PDPL Art. 29 + ZATCA Tags 1..9)
const profile = createGccAirlockPolicyProfile('saudi-sme');
console.log({ profileId: profile.profileId, airgapLocked: profile.airgapLocked });

// 3. تصريف جميع قواعد ocsf-agent-v1 الـ 28 عبر 6 لهجات SIEM (168 مخرجاً)
const pack = exportAirlockSigmaPack();
console.log({ rules: pack.totalRules, dialects: pack.dialects.length });
```

</div>

راجع أدلة الحزم: [`@j-tech-sa/airlock`](packages/airlock/README.md)، و[`@j-tech-sa/airlock-ui`](packages/airlock-ui/README.md)، و[`@j-tech-sa/airlock-cli`](packages/airlock-cli/README.md).

---

## 2. إعدادات عملاء MCP الجاهزة للنسخ

ضع `J-Airlock` أمام أي خادم `stdio` MCP محلي عبر `StdioClientTransport`. تُوسَم الأدوات الخارجية المجهولة التي تُحدث تغييرات بـ `reversible: false` افتراضياً ما لم تتوفر دالة `compensate()` موثقة.

### 2.1 Claude Desktop

أضف المقطع التالي إلى ملف `claude_desktop_config.json`:

<div dir="ltr">

```json
{
  "mcpServers": {
    "filesystem-airlocked": {
      "command": "npx",
      "args": [
        "-y",
        "@j-tech-sa/airlock-cli",
        "proxy",
        "--profile",
        "saudi-sme",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "./workspace"
      ]
    }
  }
}
```

</div>

### 2.2 Claude Code

أضف المقطع إلى ملف `.mcp.json` في جذر المستودع:

<div dir="ltr">

```json
{
  "mcpServers": {
    "repo-airlocked": {
      "type": "stdio",
      "command": "pnpm",
      "args": [
        "dlx",
        "@j-tech-sa/airlock-cli",
        "proxy",
        "--profile",
        "saudi-sme",
        "--",
        "node",
        "./my-mcp-server.js"
      ]
    }
  }
}
```

</div>

### 2.3 Cursor

أضف المقطع إلى ملف `.cursor/mcp.json`:

<div dir="ltr">

```json
{
  "mcpServers": {
    "ops-airlocked": {
      "command": "j-airlock",
      "args": [
        "proxy",
        "--profile",
        "strict-airgap",
        "--",
        "node",
        "./my-mcp-server.js"
      ]
    }
  }
}
```

</div>

---

## 3. لماذا J-Airlock

تحتاج الفرق التي تشغّل وكلاء الذكاء الاصطناعي في بيئات منظمة إلى أكثر من إخفاء نصي أحادي الاتجاه أو وكلاء MCP دون ضمانات تراجع. يجمع **`J-Airlock`** حماية الخروج (**الباب 1**) وحوكمة تنفيذ الأدوات (**الباب 2**) والتعمية القابلة للعكس وسلسلة التدقيق ما بعد الكم في مستودع واحد بترخيص `Apache-2.0`:

| ما الذي يتعطل بدون J-Airlock | ما الذي يقدمه J-Airlock | المقياس المعتمد |
| :--- | :--- | :--- |
| **الحجب الأحادي `[REDACTED]` يعطّل واجهات API** بينما تمرر الوكلاء غير المحمية البيانات الشخصية خاماً | **التعمية القابلة للعكس عبر `PiiSessionVault` (النمطان `1` و`2`) وأسماء Arm C المختصرة:** تحافظ على اكتمال المهام وتفك التعمية في الذاكرة فقط وتكشف أي تعديل بحرف واحد وتصفّر مصفوفات `Uint8Array` | **`0 B` تسرب بيانات خام** · **`100.0%` (`60/60`)** إتمام المهام · **`100.0%`** كشف التلاعب |
| **تعطيل السحابة يخفي أخطاء السيادة** أو يترك فجوات SSRF وإعادة توجيه DNS | **أولوية السياسات قبل الجاهزية (`403` قبل `503`) ونقل مربوط بعنوان IP:** يحظر الأهداف غير المصرح بها وبيانات ZATCA الخارجية وروابط metadata وCGNAT وتجاوز الميزانية أو الحلقات قبل إرسال أي بايت | **`8/8`** إغلاق افتراضي · **`28/28`** حظر Non-PRC · **`14/14`** حظر SSRF · **`0.0 B` WAN** |
| **خوادم MCP المغلقة ومواصفات OpenAPI الضخمة** تضخّم سياق النموذج وتختلق وعود تراجع | **وكيل `Tier A` بصدق `reversible: false` وتغليف `Tier B` (`wrap-openapi`):** `403 ERR_NEEDS_UNDO_HANDLER` وقفل `409 ERR_DRYRUN_STATE_DRIFT` واستئناف `UNDO_FAILED` عبر `--resume` | توفير **`94.40%`–`96.12%`** من رموز OpenAPI مقابل JSON · **`50/50`** `409` · **`20/20`** `UNDO_FAILED` |
| **نماذج التقييم السحابية تفتقر للمعايرة** بينما تفشل التعبيرات النمطية وحدها أمام الهجمات | **بوابة `J-Decision-4B` المعايرة الاختيارية مع كشف OOD الهندسي:** `0` رمز إخراج في RiskGate ضمن سقف `<= 7,702 MiB` على بطاقة `8 GB` وامتناع تلقائي عند انخفاض الثقة | **`0.00%`** تنفيذ غير آمن أو رفض خاطئ على `test` (`540`) و`ood` (`340`) |
| **سجلات JSON قابلة للتلاعب** وNode `22` يرفض توليد `ML-DSA-65` الأصلي | **تنفيذ Pure-TS FIPS 204 `ML-DSA-65` مع `Ed25519` وحزمة إثبات ثنائية اللغة:** `ocsf-agent-v1` (`99` عموداً و`298` اسماً مستعاراً) و`28` قاعدة Sigma عبر `6` لهجات وبيانات NDMO اختيارية | **`168/168`** مخرج SIEM · **`160/160`** متجه NIST ACVP · **`6/6`** رفض تلاعب |

### 3.1 نطاق الاستخدام ومتى لا تستخدم J-Airlock

- **بوابة عمليات مستقلة لا منصة SIEM كاملة:** يغلّف `J-Airlock` استدعاءات النماذج والأدوات ولا يحل محل منصة SIEM مؤسسية أو مزوّد هوية مركزي.
- **CPU أولاً مع دعم GPU اختياري:** لا يتطلب التثبيت الافتراضي أي ذاكرة GPU (`0.0 MiB` VRAM)؛ ويتطلب التفعيل الاختياري لنموذج `J-Decision-4B Q4_0` تثبيت `@j-tech-sa/decision-llama` وثنائية CUDA فقط (`<= 7,702 MiB`).
- **فحص هيكلي محلي فقط لـ ZATCA:** تتحقق دالة `validateZatcaStructuralPayload()` من بنية **وسوم ZATCA Phase-2 Tags `1..9`** محلياً (`structuralPreCheckOnly: true`) ولا تغني عن الربط المباشر مع بوابة فاتورة أو التقييم القانوني.
- **عمليات إلغاء قابلة لإعادة المحاولة:** تظل أدوات `Tier A` دون خطاف `compensate()` موثق مصنّفة بصدق كـ `reversible: false`، ويتطلب أمر `j-airlock rewind --resume` مسارات إلغاء قابلة لإعادة التنفيذ بأمان (idempotent).

---

## 4. البنية المعمارية وهيكل الحزم الثلاث

<div dir="ltr">

```mermaid
flowchart LR
  Agent["AI Agent / MCP Host"] --> D1["Door 1: Egress Airlock (Default OFF)"]
  Agent --> D2A["Door 2 Tier A: MCP Proxy (stdio / HTTP)"]
  Agent --> D2B["Door 2 Tier B: wrap-openapi REST Proxy"]

  D1 --> Guards["403 Non-PRC, ZATCA, SSRF (Before 503)"]
  Guards --> Vault["PiiSessionVault (Modes 1 & 2, Arm C)"]
  Vault --> Adapters["8 Canonical Runtimes"]

  D2A --> Rbac["RBAC + Scrub + Honest reversible: false"]
  D2B --> Wal["dryRun 409 Drift + SqliteWalUndoLedger"]

  Adapters --> Spine["ocsf-agent-v1 + 28 Sigma Rules + 6 Dialects"]
  Rbac --> Spine
  Wal --> Spine
  Spine --> PQ[".jflight Ed25519 + ML-DSA-65 + Proof Pack"]
  PQ --> UI["@j-tech-sa/airlock-ui (127.0.0.1 Strict CSP)"]
```

</div>

| الحزمة | الإصدار | المسارات والأدوات | الاعتماديات الرئيسية |
| :--- | :---: | :--- | :--- |
| [`@j-tech-sa/airlock`](packages/airlock/README.md) | `1.1.0` | `9` مسارات فرعية (`.` و`./schema` و`./policy` و`./recorder` و`./egress` و`./proxy` و`./openapi` و`./report` و`./cli`)؛ دون `@j-tech-sa/taac-ui` | `hono` (`4.13.28`) و`yaml` و`zod` و`@modelcontextprotocol/sdk` (`1.32.3`) واعتماديات peer (`taac* 0.7.0` و`decision* 1.1.0` و`sigma 1.1.0` واختيارياً `duckdb` و`decision-llama`) |
| [`@j-tech-sa/airlock-ui`](packages/airlock-ui/README.md) | `1.1.0` | وحدة تحكم محلية ثنائية اللغة بـ Strict CSP (`AirlockConsoleHost` و`startDrawerServer`) | `hono` (`4.13.28`) و`zod` واعتماديات peer (`airlock >=1.1.0` و`taac* 0.7.0`) |
| [`@j-tech-sa/airlock-cli`](packages/airlock-cli/README.md) | `1.1.0` | أداتا `j-airlock` و`airlock` (`./dist/cli-bin.js` بصلاحية `0755`) و`10` أوامر | اعتماديات تشغيل مباشرة لـ `npx`/`pnpm dlx` و`@j-tech-sa/decision-llama` اختيارياً |

راجع [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) للاطلاع على آلة الحالة، وطبقات المسارات الفرعية، ووحدات CSS، ونموذج الثقة الخالي من الاتصال الخارجي. كما يتوفر طقم حاويات معزول ومحصّن اختياري ([`Dockerfile`](Dockerfile) و[`.dockerignore`](.dockerignore) و[`docker-compose.airgap.yml`](docker-compose.airgap.yml)) يعمل بالمستخدم غير الجذري `10001:10001` ونظام ملفات للقراءة فقط (`--read-only`) و`--cap-drop=ALL` وشبكة `network_mode: "none"` افتراضياً مع ملف `ui` اختياري مربوط حصرياً بالعنوان `127.0.0.1:4480` ودون إضافة أي اعتماديات تشغيل — راجع [`docs/DEPLOYMENT.md` §7](docs/DEPLOYMENT.md#7-offline-container-kit-and-air-gap-sha256-transfer).

---

## 5. المخططات المرجعية القابلة للتشغيل

تتوفر ثلاثة مخططات مرجعية ثنائية اللغة تعمل محلياً بالكامل ببيانات اصطناعية متوافقة مع **المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL Article 29)**:

| المخطط المرجعي | السيناريو | أمر التشغيل |
| :--- | :--- | :--- |
| [**السفر والمصروفات لدول الخليج**](examples/travel-expense-gcc/README.ar.md) ([EN](examples/travel-expense-gcc/README.md)) | تغليف OpenAPI `3.1.0` (`Tier B`)، سقف `2,500 SAR` مقابل تصعيد `3,200 SAR` لدور `team`، وسوم ZATCA `1..9`، قفل انحراف `409`، استئناف `UNDO_FAILED`، وحدة التحكم، وحزمة الإثبات | `CUDA_VISIBLE_DEVICES="" J_AIRLOCK_ALLOW_LOOPBACK=1 node --import ./scripts/wan-egress-guard.mjs examples/travel-expense-gcc/run.mjs --json` |
| [**المكاتب الخلفية للشركات الصغيرة والمتوسطة**](examples/sme-backoffice/README.ar.md) ([EN](examples/sme-backoffice/README.md)) | فواتير عربية وإنجليزية بأرقام مشرقية `٠-٩`، رفض `403` لـ ZATCA الخارجية، صدّ حقن الموجهات، تصدير `6` لهجات SIEM (`168/168`)، وفحص صفر بيانات شخصية | `CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/sme-backoffice/run.mjs --json` |
| [**بوابة وكيل البرمجة عبر MCP**](examples/coding-agent-mcp/README.ar.md) ([EN](examples/coding-agent-mcp/README.md)) | تغليف خادم `stdio` MCP فعلي عبر `StdioClientTransport`، تجريد الأسرار البيئية، إخفاء `AKIA` والبيانات الشخصية، حجب أوامر الصدفة وCIDR، وصدق `reversible: false` مع خطاف `compensate()` اختياري | `CUDA_VISIBLE_DEVICES="" node --import ./scripts/wan-egress-guard.mjs examples/coding-agent-mcp/run.mjs --json` |

---

## 6. نتائج القياسات المعتمدة والحدود الصريحة

جميع الأرقام مأخوذة مباشرةً من [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) تحت `CUDA_VISIBLE_DEVICES=""` (`0.0 MiB` VRAM و`0.0 B` WAN ووضع `powersave` بعد `3` جولات إحماء و`10` جولات مقاسة) وتقييم واحد ببطاقة CUDA `sm_120` (ضمن سقف `<= 7,702 MiB`). **نتيجة حزمة الاختبارات المقاسة في `v1.1.0`:** **`106/106` اختباراً ناجحاً عبر `19` مجموعة / `25` ملف `.test.ts`** (`@j-tech-sa/airlock`: `88` [`86` غير متصل + `2` loopback] / `15` مجموعة؛ `@j-tech-sa/airlock-ui`: `7` / `2` مجموعة؛ `@j-tech-sa/airlock-cli`: `11` / `2` مجموعة؛ `0` فشل، `0` متجاوز، `0` ملغى).

| المجال | المقياس المعتمد | النتيجة المقاسة |
| :--- | :--- | :--- |
| **خصوصية وزمن الباب 1** | تعمية وفك تعمية `PiiSessionVault` Arm C في الذاكرة | **`0.2305 ms` وسيط / `0.2448 ms` p95** (`c0`، `4,338.39 ops/s`) · `0.2182 ms` وسيط (`c0-7`) |
| **اختبار النموذج المحلي** | `gemma-4-E4B` Arm A مقابل Arm C (`N = 60` EN/AR) | تطابق **`100.00%`** في كليهما · خفض متوسط الكمون **`-41.15%`** مع Arm C (`1,466.55 -> 863.08 ms`) |
| **الباب 2 (`Tier A` و`Tier B`)** | وكيل `Tier A` مع SQLite Sigma · توفير `wrap-openapi` | **`1.1230 ms` وسيط** (`c0`) · خفض **`96.12%`** (`4` مسارات) و**`94.40%`** (`50` مساراً) مقابل JSON |
| **إعادة تشغيل SIEM (`100k` حدث)** | `SqliteSigmaEngine` مقابل `DuckDbSigmaEngine` (`256MB`) | **`62.2573 ms` (`1,606,237 ev/s`، `7.67x`)** على `c0-7` · تطابق SHA-256 بنسبة **`100%`** (`28/28`) |
| **حارس المعرّفات وفحص 7 أسطح** | `500,000` اختبار UUID/hex ومسح شامل للسجلات | **`0/500,000` إنذار كاذب** (`8/8` كشف PAN) · **`0` تسرب بيانات** (`5.31 MB` قبل الإغلاق) |
| **بوابة `4B` المعايرة** | مجموعة `test` (`540`: `260 MIT` + `280 gcc`) و`ood` (`340`) | `test`: دقة **`95.56%`**، `ECE15 = 0.041955`، **`0.00%`** تنفيذ غير آمن أو رفض خاطئ، **`3,332 MiB`** VRAM |
| **كشف OOD والبداية الباردة** | `novelAttacksVsBenignTest` · `N = 50` | **`0.971737` AUROC** · بقاء `SAC@5%` و`SAC@1%` عند `Infinity` دون حد العينات |

**أبرز الحدود الصريحة (القائمة الكاملة من `12` بنداً في [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md#6-candid-tradeoffs-and-honest-boundaries)):**

- تفتقر عينة `BIPIA` المعاد استخدامها إلى نصوص `EmailQA` (`emailQaContextAvailable: false`)، كما تتضمن قوالب `InjecAgent` الحميدة العبارة الحرفية `"<Attacker Instruction>"` (`AUROC 0.372396` على `test`، ويمنع توجيه `stepUp` الآمن أي تنفيذ خاطئ)، ويبلغ مؤشر `diagnosticAllOodVsAllTest` قيمة `0.467952` مقابل `0.971737` لعزل الهجمات الجديدة.
- يعتمد `SAC@5%` المضاد للتخفيف السقف الحتمي `0.999` (`164/540` على `test` و`101/340` على `ood`) وتظل عتبة `asymmetricRisk` عند `Infinity` (`allowStepUpRate = 1.0`) حتى تتجاوز بيانات المعايرة `N >= 104` و`N >= 528`.
- تصفّر `wipeAirlockSessionRam()` مصفوفات `Uint8Array` المملوكة في مكانها، بينما تبقى سلاسل JavaScript النصية الثابتة في ذاكرة V8 حتى جمع المهملات (GC).
- يتطلب قياس دقة النسخ بين Arm A وArm C أمام واجهات السحابة الحقيقية اختبار بيئة تجهيز معتمدة باستخدام بيانات اختبار اصطناعية فقط ([`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#8-authorized-live-cloud-staging-verification-checklist)).

---

## 7. الأدلة والوثائق ومنظومة J-Tech

| الدليل | الغرض |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | البنية المعمارية للبابين، مخطط المسارات الـ `9`، `PiiSessionVault`، آلة التراجع، `ocsf-agent-v1`، `ML-DSA-65`، وأساس الواجهة |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | التثبيت المقفل `--frozen-lockfile --ignore-scripts`، وضع `--omit=optional`، إعدادات MCP، وكيل TLS 1.3 العكسي، CUDA `4B` الاختياري، طقم الحاويات المعزول والتحقق بـ `.sha256`، وقائمة التحقق السحابي |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | فصل مجموعات `MIT` عن `gcc_synthetic_apache2`، جداول الكمون والمعايرة، وملاحظة اختبارات `106/106`، والحدود الصريحة |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | جميع رموز `AIRLOCK_ERROR_CODES` الـ `25` (بما فيها `ERR_NDMO_CLASSIFICATION_DENIED`)، وأخطاء CLI/UI/التشفير، واستئناف `--resume`، و`node:sqlite` الكسول، ورموز خروج `audit-verify` |
| [`AGENTS.md`](AGENTS.md) و[`CONTRIBUTING.md`](CONTRIBUTING.md) | خريطة الوحدات، أوامر التحقق، قواعد المساهمة، DCO، و[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |

طُوّرت المنظومة وتُدار في الرياض، المملكة العربية السعودية تحت علامة **`J-Tech`** ([starify.thej.sa](https://starify.thej.sa/)) — **`4` أُسس مفتوحة المصدر بترخيص `Apache-2.0`** إلى جانب **ركيزتَين تجاريّتَين سياديّتَين خاصّتَين** (كلفة اشتراك متكررة `$0.00`، خروج شبكي افتراضي `0.0 B`، والالتزام بـ **المادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL Article 29)**). العلامات المحمية وفق [`TRADEMARKS.md`](TRADEMARKS.md) هي **`J-Tech`** و**`J-Airlock`** و**`J-TaaC`** و**`J-Decision`** و**`J-Sigma`** و**`J-Agent`** و**`J-Star`** و**`J-Cyber`**:

| المشروع | الدور | الترخيص |
| :--- | :--- | :---: |
| **`J-Airlock`** (`@j-tech-sa/airlock*`) | بوابة عمليات الذكاء الاصطناعي ثنائية الاتجاه، وكيل MCP/OpenAPI القابل للتراجع، وسلسلة `.jflight` | `Apache-2.0` |
| [**`J-TaaC`**](https://github.com/J-Tech-sa/J-TaaC) (`@j-tech-sa/taac*`) | بروتوكول التشغيل (`definePort()` / `defineTool()`) وخزنة `PiiSessionVault` وأدوات التراجع | `Apache-2.0` |
| [**`J-Decision`**](https://github.com/J-Tech-sa/J-Decision) (`@j-tech-sa/decision*`) | طبقة التحكم المعايرة للقرارات وكشف الانحراف OOD وبوابات الامتثال العربية والإنجليزية | `Apache-2.0` |
| [**`J-Sigma`**](https://github.com/J-Tech-sa/J-Sigma) (`@j-tech-sa/sigma`) | مصرّف قواعد Sigma إلى OCSF عبر `6` لهجات ومحركات SQLite/DuckDB/OpenSearch المحلية | `Apache-2.0` |
| **`J-Agent`** ([starify.thej.sa](https://starify.thej.sa/)) | الكائن الهندسي السيادي الخاص (`الكائن التقني`، مدعوم بـ `J-Star`) | تجاري / خاص |
| **`J-Cyber`** ([starify.thej.sa](https://starify.thej.sa/)) | منصة العمليات الأمنية السيادية المستقلة (`Blue/Purple/RoE-Red`) | تجاري / خاص |

---

## 8. الأمن والخصوصية وترخيص Apache-2.0

- **صفر تتبع والمادة 29 من نظام حماية البيانات الشخصية السعودي (PDPL Article 29):** تبدأ بوابة الخروج معطّلة افتراضياً (`0.0 B` خروج شبكي)، وتحجب اختبارات المستودع `14` سطحاً شبكياً عبر [`scripts/wan-egress-guard.mjs`](scripts/wan-egress-guard.mjs). استخدم دائماً بيانات اصطناعية `100%` في البلاغات والأمثلة وطلبات الدمج.
- **الإبلاغ الأمني السري:** أبلغ عن أي ثغرات محتملة عبر [`SECURITY.md`](SECURITY.md) (`security@j-tech.sa`، استجابة أولية خلال `48h` وفرز خلال `5` أيام عمل) أو عبر [GitHub Security Advisories](https://github.com/J-Tech-sa/J-Airlock/security/advisories/new).
- **الترخيص والإسناد والعلامات التجارية:** مرخّص بموجب [Apache License 2.0](LICENSE). راجع [`NOTICE`](NOTICE) لقائمة الإسناد الكاملة المشتقة من `pnpm-lock.yaml` (بما فيها `hono` و`yaml` و`zod` و`@modelcontextprotocol/sdk` و`@duckdb/node-api` الاختياري وخطوط `OFL-1.1`: `Inter` و`Alexandria` و`JetBrains Mono`)، وراجع [`TRADEMARKS.md`](TRADEMARKS.md) لإرشادات العلامات التجارية.
- **المصدر والموقع الرسمي:** طُوّر بواسطة [**`J-Tech`**](https://starify.thej.sa/) في الرياض، المملكة العربية السعودية — [`https://starify.thej.sa/`](https://starify.thej.sa/).

</div>
