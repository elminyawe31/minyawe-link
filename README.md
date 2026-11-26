# MINYAWE-LINK

> ⚡ **التطوير انتقل لمستودع [elminyawe31/lin](https://github.com/elminyawe31/lin) — MINYAWE-LINK V8.0 "Vercel Edition"**
> الموقع الحي: **https://minyawe-link.vercel.app**

هذا المستودع (v6.5) هو النسخة القديمة ذات التخزين المحلي — محفوظ للأرشيف فقط، ولم يعد قيد التطوير.

## V8.0 — Vercel Edition (الكود في مستودع `lin`)

نظام استضافة ملفات سحابي 100% — **صفر تخزين محلي**، صفر استهلاك لـ Fast Origin Transfer:

- **رفع مباشر من المتصفح** للمزود السحابي (حتى 100MB) — الملف عمره ما يلمس السيرفر
- **تشغيل/تحميل بتحويلة 302** — /e و /d و /i تحويلة شفافة للمزود، والـ Range مدعوم للبث
- **سلسلة مزودين دائمة**: OnlyFiles → Pixeldrain (keep-alive يومي ضد حذف عدم النشاط) → 0x0.st — Catbox اختياري (معطّل افتراضياً: يحجب عناوين مراكز البيانات وفيها Vercel)
- **Postgres (Neon)** للفهرس والسجلات + **cron يومي** للصيانة والـ keep-alive
- **روابط بيضاء بالكامل**: /v صفحة عرض • /e بث مباشر • /d تحميل • /i لينك قصير — لينكات المزودين لا تظهر في أي واجهة
- **الاحتفاظ الافتراضي: دائم** (خيارات: 1h / 24h / 7d / 30d / دائم)
- ألبومات، باسورد للملفات، عداد مشاهدات، لوحة أدمن، API كامل (`/api/docs` + `/llms.txt`)

## التشغيل

```bash
git clone https://github.com/elminyawe31/lin
cd lin
npm install
# على Vercel: اربط مستودع lin + Vercel Postgres + متغيرات البيئة (الدليل في README بتاع lin)
```

Dev **ELMINYAWE**
