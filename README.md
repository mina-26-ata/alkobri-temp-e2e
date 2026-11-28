# مشروع «الكوبري» (Al-Kobri)

نظام مشاركة شاشة وتحكم عن بُعد بيد المستخدم لنظام **Windows 10 x64** مصمّم ليقوده وكيل مساعد شخصي بالذكاء الاصطناعي (أو مستخدم بشري) عبر واجهة متصفح محلية موثوقة، مع موافقة محلية إلزامية لكل جلسة وتشفير من طرف لطرف لحركة الجلسة (`ALKOBRI-PROTO v1` / `ALKOBRI-E2EE v1`).

---

## 1. المسار التقني الموحّد ومتطلبات التشغيل على Windows 10 x64

تم توحيد تطبيق المضيف بالكامل في مشروع **`C# (.NET Framework 4.8)`** واحد بدون أي أجزاء منفصلة:

- **لماذا هذا المسار هو الأنسب والأكثر محمولية على Windows 10 x64؟**
  1. يأتي كلٌّ من وقت التشغيل `.NET Framework 4.8` ومترجم `csc.exe` (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) **مدمجًا افتراضيًا في كل نسخة Windows 10 x64** دون أي تنزيل خارجي أو تثبيت حزم.
  2. ينتج ملف تنفيذي محمول واحد فقط **`d:\alkobri\dist\alkobri.exe`** (~45–60 KB) بلا مكتبات `DLL` خارجية وبلا مثبتات وبلا خدمات خلفية.
  3. يعمل كعملية مرئية واحدة؛ فتحه لا يمنح أي وصول، وإغلاق النافذة ينهي الاتصال ويحرّر أي مفاتيح معلّقة ويغلق البرنامج بالكامل.

---

## 2. هيكل المشروع الكامل ونقاط التشغيل

```text
d:\alkobri\
├── dist\
│   └── alkobri.exe                        # الملف التنفيذي المحمول الموحّد لويندوز (بعد تشغيل build.ps1)
├── host-win\                              # تطبيق المضيف الكامل على Windows 10 x64 (C# موحّد)
│   ├── build.ps1                          # سكربت البناء الرسمي بمترجم ويندوز المدمج csc.exe
│   └── src\
│       ├── MainWindowAndEntry.cs          # نقطة التشغيل [STAThread] Main + النافذة الرئيسية ومسار الجلسة الموحّد
│       ├── PairingAndHandshakeService.cs  # الاقتران، التحقق من SAS، التحدي، واشتقاق مفاتيح الجلسة
│       ├── WsTransportChannel.cs          # عميل WebSocket الصادر (WSS TLS 1.2+ / WS)
│       ├── SessionCipherManaged.cs        # ECDH P-256 + HKDF-SHA256 + AES-256-GCM وعدّاد الحزم المستمر
│       ├── HostCryptoPrimitives.cs        # تواقيع ECDSA P-256 (IEEE P1363) وتنسيق SPKI
│       ├── TranscriptAndCodec.cs          # بايتات التوقيع القانونية وترميز إطارات الشاشة والإدخال
│       ├── ScreenTileProvider.cs          # التقاط الشاشة وتقسيم مربعات التغيير 128x128 بترميز JPEG
│       ├── NativeInputExecutor.cs         # منفّذ SendInput مع DPI وVIRTUALDESK 0..65535 والتراجع الجزئي
│       ├── HostGuiForms.cs                # نافذة الموافقة المحلية وشريط الجلسة العائم بزر الإيقاف الفوري
│       └── DpapiStore.cs                  # تخزين الهوية والأجهزة المقترنة محميًا بـ Windows DPAPI
├── worker\                                # وسيط الاتصال السحابي (Cloudflare Worker + SQLite DO)
│   ├── wrangler.toml                      # إعداد SQLite-backed Durable Object (`new_sqlite_classes`)
│   └── src\
│       ├── index.mjs                      # نقطة تشغيل Worker مع WebSocket Hibernation API
│       └── room-do-logic.mjs              # منطق الغرفة وتحديد المعدل وحفظ المالك في SQLite
├── viewer\                                # واجهة التحكم المحلية الموثوقة للمساعد الآلي
│   ├── serve-local.mjs                    # نقطة تشغيل خادم الواجهة المحلي المقيّد بـ 127.0.0.1
│   ├── index.html                         # واجهة المتصفح (CSP صارم script-src 'self' + Canvas 1:1)
│   ├── app.mjs                            # ربط البث والماوس/الكيبورد وتصدير window.alkobriAgent
│   ├── idb-keystore.mjs                   # حفظ مفتاح المساعد غير القابل للاستخراج في IndexedDB
│   └── webrtc-upgrade.mjs                 # ترقية WebRTC الاختيارية والعودة السلسة إلى WSS
├── proto\                                 # المكتبة البروتوكولية المشتركة للواجهة والاختبارات
└── tests\                                 # اختبارات البروتوكول والتشفير ومسار التنفيذ والوسيط
```

---

## 3. تعليمات البناء والتشغيل والإزالة الكاملة

### أ. بناء تطبيق المضيف (`alkobri.exe`)
من PowerShell على Windows 10 x64:
```powershell
powershell -ExecutionPolicy Bypass -File d:\alkobri\host-win\build.ps1
```
للتحقق الذاتي غير المتصل (التشفير + مسار تحويل وتنفيذ إحداثيات `VIRTUALDESK` `0..65535` في الذاكرة دون فتح نافذة أو حقن فعلي):
```powershell
d:\alkobri\dist\alkobri.exe --self-test
```

### ب. تشغيل واجهة المتصفح المحلية الموثوقة للمساعد الآلي
```powershell
node d:\alkobri\viewer\serve-local.mjs
```
ثم يفتح المساعد الآلي الرابط المحلي الآمن: `http://127.0.0.1:8788/viewer/index.html` ويستخدم عناصر الصفحة أو الواجهة البرمجية `window.alkobriAgent`.

### ج. نشر وسيط الاتصال على Cloudflare Free (بعد موافقتك وإنشاء حساب مجاني بلا بطاقة)
```powershell
cd d:\alkobri\worker
npx.cmd wrangler deploy
```

### د. تشغيل المضيف وإقران المساعد
1. افتح `d:\alkobri\dist\alkobri.exe` يدويًا (يبدأ في وضع **«متوقف»**).
2. ضع رابط الوسيط واضغط **«فتح الاستقبال»**.
3. للاقتران الأول فقط: اضغط **«توليد رمز»** وانسخ **معرّف الغرفة** و**رمز الاقتران** للمساعد، ثم طابق رمز **SAS (6 أرقام)** واضغط **«موافقة وحفظ الاقتران»**.
4. في كل جلسة لاحقة: يطلب المساعد الجلسة بدون رمز مؤقت، فتظهر نافذة الموافقة المحلية (التركيز الافتراضي على **«رفض»**)؛ وعند الموافقة يظهر الشريط العلوي الأحمر مع زر **«إيقاف فوري»**.

### هـ. الإزالة الكاملة (Uninstall)
البرنامج لا يسجّل أي خدمة ولا يكتب في سجل الإقلاع (`Registry Run`). لإزالته تمامًا:
1. أغلق `alkobri.exe`.
2. احذف ملف بيانات الاقتران المحلي المشفّر: `%LOCALAPPDATA%\AlKobri\host-state.dpapi`.
3. احذف مجلد `d:\alkobri`.
