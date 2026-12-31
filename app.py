"""
בר במדבר - שרת האפליקציה (FastAPI + MongoDB), רץ על Vercel.

כל הפעולות עוברות דרך POST /api עם {action, token, payload}, וחוזרות כ-{ok, data} או {ok: false, error, code}.

מניעת דריסות:
- לכל רשומה (פריט מלאי, מתכון, מוצר, קונה) יש version. עדכון מתבצע רק אם version לא השתנה
  (update_one עם תנאי על version, פעולה אטומית במונגו). אחרת חוזרת שגיאת CONFLICT עם הרשומה העדכנית.
- כל קנייה בערב היא מסמך חדש עם מזהה שנוצר בטלפון, כך ששליחה כפולה לא נרשמת פעמיים.
- חיוב מסמן שורות רק אם הן עדיין open, כך ששני חיובים במקביל לא יחייבו אותה שורה פעמיים.
"""
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pymongo import MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError

APP_VERSION = "2.3.0"
TZ = ZoneInfo("Asia/Jerusalem")
SEED = json.loads((Path(__file__).parent / "seed.json").read_text(encoding="utf-8"))
# מתכוני הבר מקובץ "cocktail cards" שאלי שלח ב-30.12.2026. אלה המתכונים היחידים באפליקציה.
COCKTAILS = json.loads((Path(__file__).parent / "cocktails.json").read_text(encoding="utf-8"))
COCKTAILS_SOURCE = "cards-2026-12-30"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

_client = None


def get_db():
    """חיבור אחד לכל מופע של הפונקציה (Vercel משתמש בו שוב בין בקשות)."""
    global _client
    if _client is None:
        uri = os.environ.get("MONGODB_URI") or os.environ.get("MONGO_URL")
        if not uri:
            raise AppError("SETUP", "חסר חיבור לבסיס הנתונים (MONGODB_URI)")
        _client = MongoClient(uri, appname="bar-bamidbar", serverSelectionTimeoutMS=8000)
    return _client[os.environ.get("MONGODB_DB", "bar_bamidbar")]


class AppError(Exception):
    def __init__(self, code, message, current=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.current = current


# ---------------------------------------------------------------- helpers

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def today_str():
    return datetime.now(TZ).strftime("%Y-%m-%d")


def num(v):
    try:
        return float(str(v if v is not None else "").replace(",", ".")) if str(v).strip() != "" else 0
    except ValueError:
        return 0


def clean_num(x):
    x = num(x)
    return int(x) if float(x).is_integer() else round(x, 2)


def text(v, limit=4000):
    return str(v if v is not None else "").strip()[:limit]


def out(doc):
    if not doc:
        return doc
    d = dict(doc)
    d["id"] = d.pop("_id")
    return d


def new_id():
    return uuid.uuid4().hex


def log(db, user, action, details=""):
    try:
        db.log.insert_one({"ts": now_iso(), "user": user, "action": action, "details": str(details)[:500]})
    except Exception:
        pass


# ---------------------------------------------------------------- settings & auth

PUBLIC_SETTINGS = ["BAR_NAME", "SECRETARIAT_EMAIL", "RESTOCK_OWNER", "LOW_RATIO", "SHIFTS_SHEET_URL", "shiftsSyncedAt", "shiftsSyncError"]


def hash_pin(pin, salt):
    return hashlib.sha256((salt + ":" + pin).encode()).hexdigest()


def ensure_setup(db):
    """בפעם הראשונה: יוצר הגדרות ומכניס נתוני פתיחה. בטוח גם כשכמה בקשות מגיעות יחד."""
    s = db.settings.find_one({"_id": "main"})
    if s:
        return s
    salt = secrets.token_hex(8)
    pin = os.environ.get("INITIAL_PIN", "1234")
    doc = {
        "_id": "main", "BAR_NAME": "בר במדבר", "SECRETARIAT_EMAIL": "", "RESTOCK_OWNER": "", "LOW_RATIO": 0.5,
        "pin_salt": salt, "pin_hash": hash_pin(pin, salt), "token_secret": secrets.token_hex(32),
        "pin_stamp": secrets.token_hex(4), "createdAt": now_iso(),
    }
    try:
        db.settings.insert_one(doc)
    except DuplicateKeyError:
        return db.settings.find_one({"_id": "main"})
    stamp = {"active": True, "version": 1, "updatedAt": now_iso(), "updatedBy": "setup"}
    for coll in ("inventory", "recipes", "products"):
        if db[coll].estimated_document_count() == 0:
            db[coll].insert_many([dict(r, _id=new_id(), **stamp) for r in SEED[coll]])
    db.sales.create_index([("status", 1), ("evening", 1)])
    db.restocks.create_index([("ts", -1)])
    return doc


def b64e(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(settings, body):
    return b64e(hmac.new(settings["token_secret"].encode(), body.encode(), hashlib.sha256).digest())


def login(db, settings, p, ip=""):
    name = text(p.get("name"), 60)
    pin = text(p.get("pin"), 40)
    if not name:
        raise AppError("AUTH", "צריך למלא שם")
    # הגנה מניחוש: אחרי 10 טעויות ב-10 דקות מאותה כתובת, הכניסה ממנה ננעלת ל-10 דקות
    key = "ip:" + (ip or "unknown")
    lock = db.loginfail.find_one({"_id": key}) or {}
    if lock.get("count", 0) >= 10 and time.time() - lock.get("since", 0) < 600:
        raise AppError("AUTH", "יותר מדי ניסיונות שגויים. נסו שוב בעוד כמה דקות")
    if not hmac.compare_digest(hash_pin(pin, settings["pin_salt"]), settings["pin_hash"]):
        if time.time() - lock.get("since", 0) > 600:
            db.loginfail.update_one({"_id": key}, {"$set": {"count": 1, "since": time.time()}}, upsert=True)
        else:
            db.loginfail.update_one({"_id": key}, {"$inc": {"count": 1}}, upsert=True)
        raise AppError("AUTH", "קוד שגוי")
    exp = int(time.time()) + 120 * 86400
    body = b64e(json.dumps({"n": name, "e": exp, "p": settings["pin_stamp"]}, ensure_ascii=False).encode())
    log(db, name, "login")
    return {"token": body + "." + sign(settings, body), "name": name}


def verify(settings, token):
    if not token or "." not in token:
        raise AppError("AUTH", "צריך להתחבר")
    body, sig = token.split(".", 1)
    if not hmac.compare_digest(sign(settings, body), sig):
        raise AppError("AUTH", "צריך להתחבר מחדש")
    data = json.loads(b64d(body))
    if data["e"] < time.time():
        raise AppError("AUTH", "ההתחברות פגה, צריך להתחבר מחדש")
    if data["p"] != settings["pin_stamp"]:
        raise AppError("AUTH", "הקוד שונה, צריך להתחבר מחדש")
    return data["n"]


def public_settings(s):
    r = {k: s.get(k, "") for k in PUBLIC_SETTINGS}
    r["LOW_RATIO"] = num(r["LOW_RATIO"]) or 0.5
    return r


# ---------------------------------------------------------------- generic versioned records

def active(db, coll):
    return [out(d) for d in db[coll].find({"active": True})]


def upsert(db, coll, obj, user, fields, numeric=()):
    vals = {}
    for f in fields:
        if f in obj and isinstance(obj[f], (list, bool)):
            vals[f] = obj[f]
        elif f in obj and obj[f] is not None:
            vals[f] = clean_num(obj[f]) if f in numeric and str(obj[f]).strip() != "" else (
                "" if f in numeric else text(obj[f]))
    if obj.get("id"):
        return versioned_update(db, coll, obj["id"], obj.get("version"), {"$set": vals}, user)
    doc = {f: ([] if f == "uses" else False if f == "pickRecipe" else "") for f in fields}
    doc.update(vals)
    doc.update({"_id": new_id(), "active": True, "version": 1, "updatedAt": now_iso(), "updatedBy": user})
    db[coll].insert_one(doc)
    log(db, user, "create " + coll, doc.get("name", ""))
    return out(doc)


def versioned_update(db, coll, rid, version, update, user, label="update"):
    """עדכון אטומי: מצליח רק אם אף אחד לא שינה את הרשומה מאז שהמשתמש ראה אותה."""
    cond = {"_id": rid}
    if version not in (None, ""):
        cond["version"] = int(num(version))
    update = dict(update)
    update.setdefault("$set", {})
    update["$set"].update({"updatedAt": now_iso(), "updatedBy": user})
    update["$inc"] = dict(update.get("$inc", {}), version=1)
    doc = db[coll].find_one_and_update(cond, update, return_document=ReturnDocument.AFTER)
    if doc is None:
        current = db[coll].find_one({"_id": rid})
        if not current:
            raise AppError("NOT_FOUND", "הרשומה לא נמצאה (אולי נמחקה)")
        raise AppError("CONFLICT", f'{current.get("updatedBy") or "מישהו אחר"} עדכן את "{current.get("name", "")}" בינתיים. '
                                   "הנתונים רועננו, אפשר לנסות שוב.", out(current))
    log(db, user, label + " " + coll, doc.get("name", ""))
    return out(doc)


# ---------------------------------------------------------------- actions

def a_bootstrap(db, s, p, user):
    since = (datetime.now(timezone.utc) - timedelta(days=62)).isoformat()
    return {
        "user": user, "appVersion": APP_VERSION, "serverTime": now_iso(),
        "settings": public_settings(s),
        "inventory": active(db, "inventory"), "recipes": active(db, "recipes"),
        "products": active(db, "products"), "members": active(db, "members"),
        "openSales": [out(d) for d in db.sales.find({"status": "open", "ts": {"$gte": since}})],
        "recentRestocks": [out(d) for d in db.restocks.find().sort("ts", -1).limit(30)],
        "billing": [out(d) for d in db.billing.find({}, {"rows": 0}).sort("ts", -1).limit(12)],
        **bootstrap_extra(db, s),
    }


def a_save_recipe(db, s, p, user):
    r = p.get("recipe") or {}
    if not text(r.get("name")):
        raise AppError("VALIDATION", "חסר שם לקוקטייל")
    if "uses" in r:
        r["uses"] = clean_uses(r["uses"])
    if "shake" in r:
        r["shake"] = bool(r["shake"])
    return upsert(db, "recipes", r, user, ["name", "nameEn", "category", "glass", "ingredients", "method", "garnish", "tags",
                                           "taste", "shake", "price", "color", "uses"], numeric=("price",))


def a_save_item(db, s, p, user):
    it = p.get("item") or {}
    if not text(it.get("name")):
        raise AppError("VALIDATION", "חסר שם לפריט")
    fields = ["name", "category", "unit", "par", "min", "notes", "size", "sizeLabel"] + ([] if it.get("id") else ["current"])
    if not it.get("id") and not str(it.get("size") or "").strip():
        it["size"], it["sizeLabel"] = default_size(text(it.get("name")))
    return upsert(db, "inventory", it, user, fields, numeric=("par", "min", "current", "size"))


def a_set_count(db, s, p, user):
    return versioned_update(db, "inventory", p.get("id"), p.get("version"),
                            {"$set": {"current": clean_num(p.get("current"))}}, user, "count")


def a_restock(db, s, p, user):
    before_doc = db.inventory.find_one({"_id": p.get("id")})
    if not before_doc:
        raise AppError("NOT_FOUND", "הפריט לא נמצא")
    before = clean_num(before_doc.get("current"))
    bought = clean_num(p.get("bought"))
    after = clean_num(p.get("after")) if str(p.get("after", "")).strip() != "" else clean_num(before + bought)
    item = versioned_update(db, "inventory", p.get("id"), p.get("version"), {"$set": {"current": after}}, user, "restock")
    rec = {"_id": new_id(), "ts": now_iso(), "user": user, "itemId": item["id"], "itemName": item["name"],
           "bought": bought, "before": before, "after": after,
           "cost": clean_num(p.get("cost")) if str(p.get("cost") or "").strip() else "", "note": text(p.get("note"), 300)}
    db.restocks.insert_one(rec)
    return {"item": item, "restock": out(rec)}


def a_save_product(db, s, p, user):
    pr = p.get("product") or {}
    if not text(pr.get("name")):
        raise AppError("VALIDATION", "חסר שם למוצר")
    if "uses" in pr:
        pr["uses"] = clean_uses(pr["uses"])
    if "pickRecipe" in pr:
        pr["pickRecipe"] = bool(pr["pickRecipe"])
    return upsert(db, "products", pr, user, ["name", "category", "price", "recipeId", "pickRecipe", "uses"], numeric=("price",))


def a_save_member(db, s, p, user):
    m = p.get("member") or {}
    name = text(m.get("name"), 100)
    if not name:
        raise AppError("VALIDATION", "חסר שם")
    if m.get("yishuv") and m["yishuv"] not in YISHUVIM:
        raise AppError("VALIDATION", "יישוב לא מוכר")
    if not m.get("id") and text(m.get("yishuv"), 40) == "אלון":
        # אלון: הרשימה מגיעה מרשימת התושבים. קונה חדש באלון נרשם לערב בלבד
        raise AppError("VALIDATION", "באלון לא מוסיפים לרשימה. אפשר לרשום קונה לערב הזה בלבד.")
    if not m.get("id"):
        same = db.members.find_one({"active": True, "name": name, "account": text(m.get("account"), 40),
                                    "yishuv": text(m.get("yishuv"), 40)})
        if same:
            return out(same)
    return upsert(db, "members", dict(m, name=name), user, ["name", "account", "phone", "yishuv"])


YISHUVIM = ["אלון", "כפר אדומים", "נופי פרת"]


def clean_uses(uses):
    res = []
    for u in uses or []:
        if u.get("itemId") and num(u.get("amount")) > 0:
            res.append({"itemId": text(u["itemId"], 80), "amount": clean_num(u["amount"])})
    return res


def deactivate(coll):
    def f(db, s, p, user):
        return versioned_update(db, coll, p.get("id"), p.get("version"), {"$set": {"active": False}}, user, "delete")
    return f


def a_add_sale(db, s, p, user):
    sid = text(p.get("id"), 80) or new_id()
    existing = db.sales.find_one({"_id": sid})
    if existing:
        return out(existing)  # שליחה כפולה (קליטה חלשה)
    if p.get("guest"):
        # קונה לערב הזה בלבד: לא נשמר ברשימת הקונים
        g = p["guest"]
        gname, gys = text(g.get("name"), 100), text(g.get("yishuv"), 40)
        if not gname:
            raise AppError("VALIDATION", "חסר שם")
        if gys and gys not in YISHUVIM:
            raise AppError("VALIDATION", "יישוב לא מוכר")
        gid = text(g.get("id"), 60)
        if not re.match(r"^guest:[A-Za-z0-9]{6,50}$", gid):
            gid = "guest:" + new_id()
        member = {"_id": gid, "name": gname, "account": text(g.get("account"), 40), "yishuv": gys}
    else:
        member = db.members.find_one({"_id": p.get("memberId")})
    if not member:
        raise AppError("NOT_FOUND", "הקונה לא נמצא")
    if p.get("productId"):
        prod = db.products.find_one({"_id": p["productId"]})
        if not prod:
            raise AppError("NOT_FOUND", "המוצר לא נמצא")
        pid, pname, price = prod["_id"], prod["name"], num(prod.get("price"))
    elif p.get("recipeId") and not p.get("productName"):
        # כפתור של קוקטייל ספציפי: השם והמחיר מהמתכון
        rec = db.recipes.find_one({"_id": p["recipeId"]})
        if not rec:
            raise AppError("NOT_FOUND", "הקוקטייל לא נמצא")
        pid, pname, price = "", rec["name"], num(rec.get("price"))
    else:
        pid, pname, price = "", text(p.get("productName"), 100), num(p.get("unitPrice"))
        if not pname:
            raise AppError("VALIDATION", "חסר שם פריט")
    recipe_id, recipe_name = "", ""
    if p.get("recipeId"):
        rec = db.recipes.find_one({"_id": p["recipeId"]})
        if rec:
            recipe_id, recipe_name = rec["_id"], rec["name"]
            pname = f"{pname}: {recipe_name}" if pname and pname != recipe_name else recipe_name
    qty = num(p.get("qty")) or 1
    sale = {"_id": sid, "ts": now_iso(), "evening": text(p.get("evening"), 10) or today_str(),
            "memberId": member["_id"], "memberName": member["name"], "memberAccount": member.get("account", ""),
            "memberYishuv": member.get("yishuv", ""),
            "productId": pid, "productName": pname, "qty": clean_num(qty), "unitPrice": clean_num(price),
            "total": clean_num(round(qty * price, 2)), "user": user, "status": "open", "batchId": "",
            "recipeId": recipe_id}
    try:
        db.sales.insert_one(sale)
    except DuplicateKeyError:
        return out(db.sales.find_one({"_id": sid}))
    return out(sale)


def a_void_sale(db, s, p, user):
    doc = db.sales.find_one_and_update({"_id": p.get("id"), "status": "open"},
                                       {"$set": {"status": "void", "voidedBy": user, "voidedAt": now_iso()}},
                                       return_document=ReturnDocument.AFTER)
    if doc is None:
        cur = db.sales.find_one({"_id": p.get("id")})
        if not cur:
            raise AppError("NOT_FOUND", "השורה לא נמצאה")
        if cur["status"] == "billed":
            raise AppError("VALIDATION", "השורה כבר נשלחה לחיוב ואי אפשר לבטל אותה")
        return out(cur)
    log(db, user, "void", f'{doc["memberName"]} - {doc["productName"]} {doc["total"]}')
    return out(doc)


def sales_query(p, status="open"):
    q = {"status": status}
    rng = {}
    if p.get("from"):
        rng["$gte"] = p["from"]
    if p.get("to"):
        rng["$lte"] = p["to"]
    if rng:
        q["evening"] = rng
    return q


def summarize(sales):
    by = {}
    for x in sales:
        key = x["memberId"]
        if str(key).startswith("guest:"):  # אותו אורח בכמה ערבים = שורה אחת
            key = "guest|" + "|".join(norm(x.get(k, "")) for k in ("memberName", "memberYishuv", "memberAccount"))
        r = by.setdefault(key, {"memberId": x["memberId"], "name": x["memberName"],
                                          "account": x.get("memberAccount", ""), "yishuv": x.get("memberYishuv", ""),
                                          "guest": str(x["memberId"]).startswith("guest:"),
                                          "total": 0, "lines": 0, "items": {}})
        r["total"] += num(x["total"])
        r["lines"] += 1
        r["items"][x["productName"]] = r["items"].get(x["productName"], 0) + num(x["qty"])
    rows = []
    for r in by.values():
        r["total"] = clean_num(round(r["total"], 2))
        r["detail"] = ", ".join(f"{k} x{clean_num(v)}" for k, v in r["items"].items())
        del r["items"]
        rows.append(r)
    rows.sort(key=lambda r: (r.get("yishuv") or "ת", r["name"]))
    return {"rows": rows, "total": clean_num(round(sum(r["total"] for r in rows), 2)), "count": len(sales)}


def a_billing_preview(db, s, p, user):
    return summarize(list(db.sales.find(sales_query(p))))


def a_create_billing(db, s, p, user):
    batch = "B" + datetime.now(TZ).strftime("%Y%m%d-%H%M%S")
    ids = [d["_id"] for d in db.sales.find(sales_query(p), {"_id": 1})]
    if not ids:
        raise AppError("VALIDATION", "אין שורות פתוחות לחיוב בטווח הזה")
    # רק שורות שעדיין פתוחות נכנסות, כך ששני חיובים במקביל לא יחייבו פעמיים
    db.sales.update_many({"_id": {"$in": ids}, "status": "open"}, {"$set": {"status": "billed", "batchId": batch}})
    billed = list(db.sales.find({"batchId": batch}))
    if not billed:
        raise AppError("CONFLICT", "השורות האלה כבר חויבו על ידי מישהו אחר")
    summ = summarize(billed)
    doc = {"_id": batch, "ts": now_iso(), "user": user, "fromDate": p.get("from", ""), "toDate": p.get("to", ""),
           "lines": len(billed), "total": summ["total"], "people": len(summ["rows"]), "rows": summ["rows"]}
    db.billing.insert_one(doc)
    log(db, user, "billing", f"{batch} {summ['total']}")
    return out(doc)


def a_get_billing(db, s, p, user):
    doc = db.billing.find_one({"_id": p.get("id")})
    if not doc:
        raise AppError("NOT_FOUND", "החיוב לא נמצא")
    return out(doc)


def a_save_settings(db, s, p, user):
    vals = p.get("settings") or {}
    upd = {}
    for k in ("BAR_NAME", "SECRETARIAT_EMAIL", "RESTOCK_OWNER"):
        if k in vals:
            upd[k] = text(vals[k], 200)
    if "SHIFTS_SHEET_URL" in vals:
        url = text(vals["SHIFTS_SHEET_URL"], 500)
        if url and not sheet_export_url(url):
            raise AppError("VALIDATION", "זה לא נראה כמו קישור לגוגל שיטס")
        upd["SHIFTS_SHEET_URL"] = url
        upd["shiftsSyncedAt"] = 0
    if "LOW_RATIO" in vals:
        upd["LOW_RATIO"] = min(1, max(0, num(vals["LOW_RATIO"]))) or 0.5
    if vals.get("PIN"):
        pin = text(vals["PIN"], 40)
        if len(pin) < 4:
            raise AppError("VALIDATION", "הקוד צריך להיות לפחות 4 תווים")
        salt = secrets.token_hex(8)
        upd.update({"pin_salt": salt, "pin_hash": hash_pin(pin, salt), "pin_stamp": secrets.token_hex(4)})
    db.settings.update_one({"_id": "main"}, {"$set": upd})
    log(db, user, "settings", ", ".join(k for k in upd if not k.startswith("pin_")) + (" +PIN" if "pin_hash" in upd else ""))
    return public_settings(db.settings.find_one({"_id": "main"}))


# ================================================================ features (v2.1)


# ---------------------------------------------------------------- migrations

SCHEMA_VERSION = 5

# גודל יחידת מלאי: כמה "יחידות בסיס" יש ביחידה אחת (מ"ל בבקבוק, בקבוקים במארז)
DEFAULT_SIZES = [
    (("קאווה",), 750, 'מ"ל'),
    (("מיץ",), 1000, 'מ"ל'),
    (("טוניק",), 1, "פחית"),
    (("בירה",), 6, "בקבוקים"),
    (("",), 700, 'מ"ל'),
]

PRODUCT_LINKS = {
    "קוקטייל": {"pickRecipe": True},
    "ספריץ": {"pickRecipe": True},
    "ג'ין טוניק": {"recipeName": "ג'ין טוניק"},
    "ערק אשכוליות": {"recipeName": "ערק אשכוליות"},
    "כוס וויסקי": {"uses": [("וויסקי", 50)]},
    "סינגל מאלט": {"uses": [("סינגל מאלט", 50)]},
    "כוס קאווה": {"uses": [("קאווה", 150)]},
    "בירה גולדסטאר": {"uses": [("גולדסטאר", 1)]},
    "בירה קורונה": {"uses": [("קורונה", 1)]},
    "בירה הוגרדן": {"uses": [("הוגרדן", 1)]},
    "בירה לף בלונד": {"uses": [("לף", 1)]},
}


def default_size(name):
    for keys, size, label in DEFAULT_SIZES:
        if any(k in name for k in keys):
            return size, label
    return 700, 'מ"ל'


def migrate(db, settings):
    """משדרג בסיס נתונים קיים. רץ פעם אחת לכל גרסה, ובטוח גם אם רץ פעמיים."""
    if settings.get("schema", 1) >= SCHEMA_VERSION:
        return settings
    before = db.settings.find_one_and_update({"_id": "main", "schema": {"$ne": SCHEMA_VERSION}},
                                             {"$set": {"schema": SCHEMA_VERSION}}, return_document=ReturnDocument.BEFORE)
    if before is None:  # מישהו אחר כבר מריץ את ההגירה
        return db.settings.find_one({"_id": "main"})
    old = before.get("schema", 1)
    if old < 2:
        migrate_v2(db)
    if old < 3:
        migrate_v3(db)
    if old < 4:
        migrate_v4(db)
    if old < 5:
        migrate_v5(db)
    return db.settings.find_one({"_id": "main"})


CATEGORY_RULES = [("מיץ", "מיצים"), ("סירופ", "סירופים (מונין)"), ("מונין", "סירופים (מונין)"), ("טוניק", "מיקסרים")]


def migrate_v3(db):
    """פיצול 'מיקסרים' לקטגוריות: מיצים, סירופי מונין, מיקסרים (טוניק וכו')."""
    for it in db.inventory.find({"category": "מיקסרים"}):
        cat = next((c for k, c in CATEGORY_RULES if k in it.get("name", "")), None)
        if cat and cat != it.get("category"):
            db.inventory.update_one({"_id": it["_id"]}, {"$set": {"category": cat}, "$inc": {"version": 1}})


def cocktail_uses(c, items):
    """ממיר [מפתח, מ"ל] לקישורי מלאי. מרכיב שאין לו פריט במלאי (מיץ לימון, מי סוכר, סודה...) לא נכנס."""
    uses = []
    for key, amt in c.get("uses", []):
        k = norm(key)
        cands = [i for i in items if k in norm(i.get("name", ""))]
        if not cands:
            continue
        it = sorted(cands, key=lambda i: len(i.get("name", "")))[0]
        if it.get("sizeLabel") == "פחית":
            amt = round(amt / 250, 2)
        uses.append({"itemId": it["_id"], "amount": clean_num(amt)})
    return uses


def cocktail_doc(c, items, user="מתכוני הבר"):
    return {"_id": new_id(), "name": c["name"], "nameEn": c.get("nameEn", ""), "category": c.get("category", ""),
            "glass": "", "ingredients": c.get("ingredients", ""), "method": c.get("method", ""),
            "garnish": c.get("garnish", ""), "tags": c.get("taste", ""), "taste": c.get("taste", ""),
            "shake": bool(c.get("shake")), "price": c.get("price", 35), "color": c.get("color", ""), "uses": cocktail_uses(c, items), "source": COCKTAILS_SOURCE,
            "active": True, "version": 1, "updatedAt": now_iso(), "updatedBy": user}


# מוצר בקופה שהיה מקושר למתכון ישן → המתכון החדש שמחליף אותו
RELINK = {"ג'ין טוניק": "ג'ין וטוניק"}


def migrate_v4(db):
    """מחליף את כל המתכונים במתכונים מהקובץ. הישנים לא נמחקים: מסומנים לא פעילים ונשמרים בעותק
    ב-recipes_archive, כך שמכירות עבר וההורדה מהמלאי שלהן לא משתנים, ואפשר להחזיר."""
    stamp = now_iso()
    old = list(db.recipes.find({"source": {"$ne": COCKTAILS_SOURCE}}))
    for r in old:
        db.recipes_archive.update_one({"_id": r["_id"]}, {"$setOnInsert": dict(r, archivedAt=stamp)}, upsert=True)
    old_names = {r["_id"]: r.get("name") for r in old}
    db.recipes.update_many({"source": {"$ne": COCKTAILS_SOURCE}, "active": True},
                           {"$set": {"active": False, "updatedAt": stamp, "updatedBy": "החלפת מתכונים"}, "$inc": {"version": 1}})
    items = list(db.inventory.find({"active": True}))
    have = {r["name"] for r in db.recipes.find({"source": COCKTAILS_SOURCE})}
    new_docs = [cocktail_doc(c, items) for c in COCKTAILS if c["name"] not in have]
    if new_docs:
        db.recipes.insert_many(new_docs)
    by_name = {r["name"]: r["_id"] for r in db.recipes.find({"source": COCKTAILS_SOURCE, "active": True})}
    for p in db.products.find({"active": True, "recipeId": {"$in": list(old_names)}}):
        oname = old_names.get(p["recipeId"])
        target = by_name.get(RELINK.get(oname, oname))
        if target:
            db.products.update_one({"_id": p["_id"]}, {"$set": {"recipeId": target}, "$inc": {"version": 1}})
    log(db, "החלפת מתכונים", "recipes replaced", len(old))


COLOR_GROUPS = ["חמוץ", "ירוק", "מתוק", "וויסקי וקפה"]


def migrate_v5(db):
    """קבוצת צבע לפי טעם (בקשת אלי 31.12): חמוץ צהוב, ירוק/בוטני, מתוק אדום, וויסקי/קפה חום.
    רק למתכונים מהקובץ שעוד אין להם קבוצה, כך ששינוי שנעשה באפליקציה לא נדרס."""
    by_name = {c["name"]: c.get("color", "") for c in COCKTAILS}
    for r in db.recipes.find({"source": COCKTAILS_SOURCE, "color": {"$in": [None, ""]}}):
        if by_name.get(r["name"]):
            db.recipes.update_one({"_id": r["_id"]}, {"$set": {"color": by_name[r["name"]]}, "$inc": {"version": 1}})
    for r in db.recipes.find({"source": COCKTAILS_SOURCE, "color": {"$exists": False}}):
        if by_name.get(r["name"]):
            db.recipes.update_one({"_id": r["_id"]}, {"$set": {"color": by_name[r["name"]]}, "$inc": {"version": 1}})


def migrate_v2(db):
    for it in db.inventory.find({"size": {"$exists": False}}):
        size, label = default_size(it.get("name", ""))
        db.inventory.update_one({"_id": it["_id"]}, {"$set": {"size": size, "sizeLabel": label}})
    items = list(db.inventory.find({"active": True}))
    for r in db.recipes.find({"uses": {"$exists": False}}):
        db.recipes.update_one({"_id": r["_id"]}, {"$set": {"uses": auto_uses(r.get("ingredients", ""), items)}})
    recipes = {r["name"]: r["_id"] for r in db.recipes.find({"active": True})}
    for p in db.products.find({"active": True}):
        link = PRODUCT_LINKS.get(p.get("name"))
        if not link or p.get("linkSet"):
            continue
        upd = {"linkSet": True, "pickRecipe": bool(link.get("pickRecipe")), "recipeId": recipes.get(link.get("recipeName"), "")}
        upd["uses"] = []
        for key, amt in link.get("uses", []):
            hit = next((i for i in items if key in i["name"]), None)
            if hit:
                upd["uses"].append({"itemId": hit["_id"], "amount": amt})
        db.products.update_one({"_id": p["_id"]}, {"$set": upd})
    db.shifts.create_index("date")
    return db.settings.find_one({"_id": "main"})


# ---------------------------------------------------------------- recipe → inventory matching

STOP = {"מיץ", "סירופ", "בירה", "מונין", "מי", "ליקר", "של"}
ALIASES = {"ורמוט אדום": "ורמוט אדום", "ורמוט מתוק": "ורמוט אדום", "אלדרפלאואר": "אלדרפלאואר",
           "למון גראס": "למון גראס", "אננס": "אננס", "סודה": "__none__", "נענע": "__none__", "ביטר": "__none__",
           "מלח": "__none__"}


def norm(s):
    return re.sub(r"[\"'׳״`()\-.,]", "", str(s or "")).strip()


def match_item(name, items):
    n = norm(name)
    for k, v in ALIASES.items():
        if k in n:
            if v == "__none__":
                return None
            cands = [i for i in items if v in norm(i["name"])]
            if cands:
                return cands[0]
    words = [w for w in n.split() if w not in STOP and len(w) > 1]
    best, score = None, 0
    for it in items:
        iname = norm(it["name"])
        s = sum(2 if w in iname.split() else (1 if w in iname else 0) for w in words)
        if "מיץ" in n and "מיץ" not in iname:
            s -= 1
        if "סירופ" in n and "סירופ" not in iname:
            s -= 1
        if s > score:
            best, score = it, s
    return best if score >= 1 else None


LINE_RE = re.compile(r"^\s*([\d.,]+)\s*(מ\"ל|מ״ל|מל|ml)?\s*(.+)$")


def auto_uses(ingredients, items):
    uses = []
    for line in str(ingredients or "").split("\n"):
        m = LINE_RE.match(line)
        if not m:
            continue
        amount, unit, name = num(m.group(1)), m.group(2), m.group(3)
        it = match_item(name, items)
        if not it:
            continue
        if it.get("sizeLabel") in ("פחית", "בקבוקים") and unit:
            amount = round(amount / 250, 2) if it.get("sizeLabel") == "פחית" else amount
        uses.append({"itemId": it["_id"], "amount": clean_num(amount)})
    return uses


# ---------------------------------------------------------------- shifts (תורנויות)

def clean_shift(p):
    team = p.get("team") or []
    if isinstance(team, str):
        team = [t.strip() for t in re.split(r"[,،\n]", team)]
    date = text(p.get("date"), 10)
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        raise AppError("VALIDATION", "תאריך לא תקין")
    return {"date": date, "lead": text(p.get("lead"), 80), "team": [text(t, 60) for t in team if text(t)],
            "notes": text(p.get("notes"), 300), "closed": bool(p.get("closed"))}


def a_save_shift(db, s, p, user, ctx):
    sh = p.get("shift") or {}
    vals = clean_shift(sh)
    if sh.get("id"):
        cur = db.shifts.find_one({"_id": sh["id"]})
        if cur and cur.get("source") == "sheet" and s.get("SHIFTS_SHEET_URL"):
            raise AppError("VALIDATION", "המשמרת הזו מגיעה מקובץ המשמרות. מתקנים אותה בקובץ, והאפליקציה תתעדכן.")
        return versioned_update(db, "shifts", sh["id"], sh.get("version"), {"$set": vals}, user, "shift")
    doc = dict(vals, _id=new_id(), active=True, version=1, updatedAt=now_iso(), updatedBy=user)
    db.shifts.insert_one(doc)
    log(db, user, "create shift", vals["date"])
    return out(doc)


def a_delete_shift(db, s, p, user, ctx):
    return versioned_update(db, "shifts", p.get("id"), p.get("version"), {"$set": {"active": False}}, user, "delete")


def a_import_shifts(db, s, p, user, ctx):
    """ייבוא חד-פעמי מטבלת התורנויות. תאריך שכבר קיים לא נדרס."""
    added = 0
    for row in p.get("shifts") or []:
        vals = clean_shift(row)
        if db.shifts.find_one({"date": vals["date"], "active": True}):
            continue
        db.shifts.insert_one(dict(vals, _id=new_id(), active=True, version=1, updatedAt=now_iso(), updatedBy=user))
        added += 1
    log(db, user, "import shifts", added)
    return {"added": added}


def shifts_window(db):
    start = (datetime.now(TZ) - timedelta(days=35)).strftime("%Y-%m-%d")
    end = (datetime.now(TZ) + timedelta(days=150)).strftime("%Y-%m-%d")
    return [out(d) for d in db.shifts.find({"active": True, "date": {"$gte": start, "$lte": end}}).sort("date", 1)]


def this_week_shift(db):
    today = datetime.now(TZ).strftime("%Y-%m-%d")
    end = (datetime.now(TZ) + timedelta(days=7)).strftime("%Y-%m-%d")
    d = db.shifts.find_one({"active": True, "date": {"$gte": today, "$lte": end}}, sort=[("date", 1)])
    return out(d) if d else None


# ---------------------------------------------------------------- סנכרון משמרות מקובץ המשמרות (גוגל שיטס)
# הקובץ משותף "לכל מי שיש קישור", אז אפשר להוריד אותו כ-CSV בלי חשבון גוגל. הקובץ הוא המקור:
# תאריך שמופיע בו מתעדכן באפליקציה לפי מה שכתוב שם. הקישור עצמו שמור בהגדרות (בבסיס הנתונים), לא בקוד.

SHEET_COLS = {"date": 1, "lead": 2, "team": range(3, 9), "notes": 9}  # B=תאריך, C=ועד, D-I=צוות ומתנדבים, J=הערות
CLOSED_WORDS = ("סגור", "פסח", "חול המועד", "בוטל")


def sheet_export_url(url):
    m = re.search(r"/spreadsheets/d/([a-zA-Z0-9_-]{20,})", url or "")
    if not m:
        return ""
    g = re.search(r"[#&?]gid=(\d+)", url)
    return f"https://docs.google.com/spreadsheets/d/{m.group(1)}/export?format=csv" + (f"&gid={g.group(1)}" if g else "")


def parse_sheet_date(val):
    m = re.match(r"^\s*(\d{1,2})\s*[./]\s*(\d{1,2})(?:\s*[./]\s*(\d{2,4}))?\s*$", val or "")
    if not m:
        return None
    d, mo = int(m.group(1)), int(m.group(2))
    y = int(m.group(3)) if m.group(3) else None
    if y is not None and y < 100:
        y += 2000
    if not (1 <= d <= 31 and 1 <= mo <= 12):
        return None
    return d, mo, y


def parse_shift_rows(rows, today=None):
    """שורות CSV -> משמרות עם תאריך מלא. השנה לא תמיד כתובה, אז היא נגזרת מהשורות שאחריה:
    הולכים מהסוף להתחלה, וכשהחודש 'קופץ' קדימה (ינואר -> דצמבר) יורדים שנה."""
    today = today or datetime.now(TZ).date()
    parsed = []
    for r in rows:
        r = list(r) + [""] * 12
        dt = parse_sheet_date(r[SHEET_COLS["date"]])
        if dt:
            parsed.append((dt, r))
    if not parsed:
        return []
    # שנה לשורה האחרונה: השנה הכתובה, או השנה שמביאה את התאריך הכי קרוב להיום
    out_rows, year, prev_mo = [], None, None
    for (d, mo, y), r in reversed(parsed):
        if y:
            year = y
        elif year is None:
            year = min((today.year - 1, today.year, today.year + 1),
                       key=lambda yy: abs((datetime(yy, mo, min(d, 28)).date() - today).days))
        elif prev_mo is not None and mo > prev_mo + 1:
            year -= 1
        prev_mo = mo
        try:
            date = datetime(year, mo, d).strftime("%Y-%m-%d")
        except ValueError:
            continue
        cells = [str(c or "").strip() for c in r]
        lead = cells[SHEET_COLS["lead"]]
        team = [c for c in (cells[i] for i in SHEET_COLS["team"]) if c]
        notes = cells[SHEET_COLS["notes"]]
        everything = " ".join([lead] + team)
        closed = any(w in lead for w in CLOSED_WORDS) or (len(set([lead] + team)) == 1 and bool(team))
        if closed:
            notes = notes or lead
            lead, team = "", []
        out_rows.append({"date": date, "lead": lead[:80], "team": [t[:60] for t in team], "notes": notes[:300],
                         "closed": closed, "raw": everything[:200]})
    out_rows.reverse()
    return out_rows


def fetch_sheet(url):
    import csv
    import io
    import urllib.request
    exp = sheet_export_url(url)
    if not exp:
        raise AppError("SETUP", "אין קישור תקין לקובץ המשמרות")
    req = urllib.request.Request(exp, headers={"User-Agent": "bar-app"})
    with urllib.request.urlopen(req, timeout=8) as r:
        body = r.read().decode("utf-8-sig", "replace")
    if body.lstrip().startswith("<"):
        raise AppError("SETUP", "הקובץ לא פתוח לצפייה למי שיש קישור")
    return list(csv.reader(io.StringIO(body)))


def sync_shifts(db, settings, user="sync"):
    url = settings.get("SHIFTS_SHEET_URL", "")
    if not url:
        return {"skipped": True}
    try:
        shifts = parse_shift_rows(fetch_sheet(url))
    except AppError as e:
        db.settings.update_one({"_id": "main"}, {"$set": {"shiftsSyncError": e.message, "shiftsSyncedAt": time.time()}})
        raise
    except Exception as e:  # noqa: BLE001
        print("sheet sync error", repr(e)[:300])
        db.settings.update_one({"_id": "main"}, {"$set": {"shiftsSyncError": "לא הצלחתי לקרוא את קובץ המשמרות",
                                                         "shiftsSyncedAt": time.time()}})
        raise AppError("SETUP", "לא הצלחתי לקרוא את קובץ המשמרות")
    start = (datetime.now(TZ) - timedelta(days=60)).strftime("%Y-%m-%d")
    shifts = [x for x in shifts if x["date"] >= start]
    seen, changed = set(), 0
    for x in shifts:
        if x["date"] in seen:
            continue
        seen.add(x["date"])
        vals = {k: x[k] for k in ("lead", "team", "notes", "closed")}
        cur = db.shifts.find_one({"date": x["date"], "active": True})
        if cur and all(cur.get(k) == v for k, v in vals.items()) and cur.get("source") == "sheet":
            continue
        if cur:
            db.shifts.update_one({"_id": cur["_id"]}, {"$set": dict(vals, source="sheet", updatedAt=now_iso(), updatedBy=user),
                                                      "$inc": {"version": 1}})
        else:
            db.shifts.insert_one(dict(vals, _id=new_id(), date=x["date"], active=True, version=1, source="sheet",
                                      updatedAt=now_iso(), updatedBy=user))
        changed += 1
    # משמרת שנמחקה מהקובץ נמחקת גם כאן (רק כאלה שהגיעו מהקובץ)
    removed = db.shifts.update_many({"active": True, "source": "sheet", "date": {"$gte": start, "$nin": list(seen)}},
                                    {"$set": {"active": False}, "$inc": {"version": 1}}).modified_count
    db.settings.update_one({"_id": "main"}, {"$set": {"shiftsSyncedAt": time.time(), "shiftsSyncError": ""}})
    if changed or removed:
        log(db, user, "sync shifts", f"{changed} changed, {removed} removed")
    return {"changed": changed, "removed": removed, "count": len(seen)}


def maybe_sync_shifts(db, settings):
    """בטעינת האפליקציה: מסנכרן אם עברו יותר מ-20 דקות. תקלה בקובץ לא מפילה את האפליקציה."""
    if not settings.get("SHIFTS_SHEET_URL") or time.time() - num(settings.get("shiftsSyncedAt")) < 1200:
        return
    try:
        sync_shifts(db, settings)
    except AppError:
        pass


# ---------------------------------------------------------------- צוות הבר (מי עושה משמרות) וקבוצת וואטסאפ למשמרת
# הטלפונים נשמרים רק בבסיס הנתונים, לא בקוד.

STAFF_LEVELS = ["צוות", "מתנדב"]


def clean_phone(v):
    d = re.sub(r"\D", "", str(v or ""))
    if d.startswith("972"):
        d = "0" + d[3:]
    return d[:15]


def a_import_members(db, s, p, user, ctx):
    """ייבוא רשימת קונים (שמות בלבד) ליישוב. שם שכבר קיים באותו יישוב לא נוסף שוב."""
    ys = text(p.get("yishuv"), 40)
    if ys not in YISHUVIM:
        raise AppError("VALIDATION", "יישוב לא מוכר")
    have = {norm(d["name"]) for d in db.members.find({"active": True, "yishuv": ys}, {"name": 1})}
    docs = []
    for nm in p.get("names") or []:
        nm = re.sub(r"\s+", " ", text(nm, 100)).strip()
        if not nm or norm(nm) in have:
            continue
        have.add(norm(nm))
        docs.append({"_id": new_id(), "name": nm, "yishuv": ys, "account": "", "phone": "", "active": True,
                     "version": 1, "updatedAt": now_iso(), "updatedBy": user})
    if docs:
        db.members.insert_many(docs)
    log(db, user, "import members", f"{ys} {len(docs)}")
    return {"added": len(docs)}


def a_save_staff(db, s, p, user, ctx):
    m = p.get("staff") or {}
    name = text(m.get("name"), 80)
    if not name:
        raise AppError("VALIDATION", "חסר שם")
    level = m.get("level") if m.get("level") in STAFF_LEVELS else "מתנדב"
    phone = clean_phone(m.get("phone"))
    if phone and not re.match(r"^0\d{8,9}$", phone):
        raise AppError("VALIDATION", "מספר הטלפון לא נראה תקין")
    return upsert(db, "staff", dict(m, name=name, level=level, phone=phone), user, ["name", "phone", "level"])


def a_delete_staff(db, s, p, user, ctx):
    return versioned_update(db, "staff", p.get("id"), p.get("version"), {"$set": {"active": False}}, user, "delete")


def a_set_shift_group(db, s, p, user, ctx):
    link = text(p.get("groupLink"), 200)
    if link and not re.match(r"^https://chat\.whatsapp\.com/[A-Za-z0-9]{10,40}/?$", link):
        raise AppError("VALIDATION", "זה לא קישור הזמנה של וואטסאפ (מתחיל ב-https://chat.whatsapp.com/)")
    doc = db.shifts.find_one_and_update({"_id": p.get("id"), "active": True},
                                        {"$set": {"groupLink": link, "updatedAt": now_iso(), "updatedBy": user}},
                                        return_document=ReturnDocument.AFTER)
    if not doc:
        raise AppError("NOT_FOUND", "המשמרת לא נמצאה")
    return out(doc)


def a_sync_shifts(db, s, p, user, ctx):
    res = sync_shifts(db, s, user)
    if res.get("skipped"):
        raise AppError("SETUP", "עוד לא הוגדר קישור לקובץ המשמרות (בהגדרות)")
    return dict(res, shifts=shifts_window(db), thisWeek=this_week_shift(db))


# ---------------------------------------------------------------- free shopping list

def a_add_shop(db, s, p, user, ctx):
    t = text(p.get("text"), 120)
    if not t:
        raise AppError("VALIDATION", "מה לקנות?")
    doc = {"_id": text(p.get("id"), 80) or new_id(), "text": t, "qty": text(p.get("qty"), 30), "done": False,
           "ts": now_iso(), "user": user}
    if not db.shoplist.find_one({"_id": doc["_id"]}):
        db.shoplist.insert_one(doc)
    return out(db.shoplist.find_one({"_id": doc["_id"]}))


def a_toggle_shop(db, s, p, user, ctx):
    doc = db.shoplist.find_one_and_update({"_id": p.get("id")}, {"$set": {"done": bool(p.get("done")), "doneBy": user}},
                                          return_document=ReturnDocument.AFTER)
    if not doc:
        raise AppError("NOT_FOUND", "הפריט לא נמצא")
    return out(doc)


def a_clear_shop(db, s, p, user, ctx):
    q = {"_id": p["id"]} if p.get("id") else {"done": True}
    r = db.shoplist.delete_many(q)
    return {"deleted": r.deleted_count}


# ---------------------------------------------------------------- receipts (סריקת קבלה)
# הקריאה עצמה (OCR) נעשית בחינם בטלפון עם Tesseract. השרת מקבל את המילים והמיקום שלהן,
# מפרק לשורות מוצר / כמות / מחיר ומתאים לפריטי המלאי. התאמות שאושרו בקבלות קודמות נלמדות.

PRICE_RE = re.compile(r"^-?\d{1,5}[.,]\d{2}-?$")
INT_RE = re.compile(r"^\d{1,3}$")
HEB_RE = re.compile(r"[\u05d0-\u05ea]")
DATE_RE = re.compile(r"(\d{1,2})[/.](\d{1,2})[/.](\d{2,4})")
QTY_MARKS = {"x", "X", "×", "*", "א", "%", "\u200ex", "\u200eX"}
TOTAL_WORDS = ("סה\"כ", "סהכ", "לתשלום", "לתשלו")
SKIP_WORDS = ("מע\"מ", "מעמ", "ויזה", "אשראי", "מזומן", "עודף", "תודה", "קופה", "קופאי", "ח.פ", "עוסק", "טל ",
              "כרטיס", "מאסטרקארד", "ישראכרט", "אמריקן", "חשבונית", "מספר", "שקית ניילון", "שקיות", "נשיאה", "פיקדון", "פקדון",
              "חיסכון", "סניף", "שעה", "שובר", "ללא", "לפני", "עסקה", "עיסקה", "מטבע", "אישור", "תוכנה", "כספית", "ביצוע")
DISCOUNT_WORDS = ("הנחה", "הנחת", "מבצע", "זיכוי")


def clean_word(t):
    return re.sub(r"[\u200e\u200f\u202a-\u202e]", "", str(t or "")).strip()


def to_price(t):
    t = clean_word(t).replace(",", ".")
    neg = t.startswith("-") or t.endswith("-")
    try:
        v = float(t.strip("-"))
    except ValueError:
        return None
    return -v if neg else v


def ocr_rows(lines):
    """[{words:[{t,x0,x1}]}] -> רשימת שורות: {words, text, price}"""
    rows, xs = [], []
    for ln in lines or []:
        ws = [{"t": clean_word(w.get("t")), "x0": float(w.get("x0") or 0), "x1": float(w.get("x1") or 0)}
              for w in (ln.get("words") or []) if clean_word(w.get("t"))]
        if ws:
            rows.append(sorted(ws, key=lambda w: -w["x1"]))  # מימין לשמאל
            xs += [w["x0"] for w in ws] + [w["x1"] for w in ws]
    if not rows:
        return []
    left, right = min(xs), max(xs)
    span = max(right - left, 1)
    out_rows = []
    for ws in rows:
        price = None
        last = ws[-1]
        # מחיר = המילה השמאלית, אם היא מספר עשרוני ויש רווח גדול לפניה (עמודת המחירים)
        if PRICE_RE.match(last["t"]) and (len(ws) == 1 or ws[-2]["x0"] - last["x1"] > span * 0.12
                                          or last["x1"] < left + span * 0.4):
            price = to_price(last["t"])
            ws = ws[:-1]
        out_rows.append({"words": [w["t"] for w in ws], "text": " ".join(w["t"] for w in ws).strip(), "price": price})
    return out_rows


def is_qty_row(r):
    toks = r["words"]
    if not toks or len(toks) > 4:
        return False
    nums = [t for t in toks if re.match(r"^\d+([.,]\d+)?$", t)]
    others = [t for t in toks if t not in nums]
    return bool(nums) and all(t in QTY_MARKS or not HEB_RE.search(t) and len(t) <= 2 for t in others) and len(others) <= 2


def qty_from_row(r, line_price):
    toks = [t.replace(",", ".") for t in r["words"]]
    decs = [float(t) for t in toks if re.match(r"^\d+\.\d+$", t)]
    ints = [int(t) for t in toks if INT_RE.match(t)]
    unit = decs[0] if decs else None
    if unit and line_price:
        q = abs(line_price) / unit
        if q >= 0.9 and abs(q - round(q)) < 0.03:
            return int(round(q)), unit
        if len(decs) >= 2 and not ints:
            return round(q, 3), unit  # מוצר שקיל: משקל X מחיר לק"ג
    if ints:
        return ints[0], unit  # המספר הימני
    return 1, unit


def fuzzy(a, b):
    import difflib
    return difflib.SequenceMatcher(None, a, b).ratio()


def receipt_match(text_val, items, learned):
    n = norm(text_val)
    if not n:
        return None
    if n in learned:
        return learned[n]
    best, score = None, 0.0
    for key, iid in learned.items():  # דמיון לשורות שאושרו בעבר (גם עם שגיאות קריאה)
        r = fuzzy(n, key)
        if r > score:
            best, score = iid, r
    if score >= 0.82:
        return best
    for k, v in ALIASES.items():
        if k in n:
            if v == "__none__":
                return None
            c = [i for i in items if v in norm(i["name"])]
            if c:
                return c[0]["_id"]
    words = [w for w in n.split() if w not in STOP and len(w) > 1 and not w.isdigit()]
    best, score = None, 0.0
    for it in items:
        iwords = [w for w in norm(it["name"]).split() if w not in STOP and len(w) > 1]
        s = 0.0
        for w in words:
            r = max([0.9 if len(w) >= 4 and (iw.startswith(w) or w.startswith(iw)) else fuzzy(w, iw)
                     for iw in iwords] or [0])
            s += 1.0 if r >= 0.85 else (0.6 if r >= 0.72 else 0)
        iname = norm(it["name"])
        for kind in ("מיץ", "סירופ", "בירה"):
            if (kind in iname) != (kind in n) and kind in ("מיץ", "סירופ"):
                s -= 0.7
        if s > score:
            best, score = it["_id"], s
    return best if score >= 0.9 else None


def pack_qty(text_val, qty, item):
    """בירות במלאי נספרות במארזים: 'גולדסטאר 6*500' x3 = 3 מארזים; 18 בקבוקים בודדים = 3 מארזים."""
    if not item or item.get("unit") != "מארז":
        return qty
    size = clean_num(item.get("size") or 6) or 6
    if re.search(r"(\d+)\s*[*xX×]\s*\d{3}|\d{3}\s*[*xX×]\s*\d+|שישי|מארז|ארגז", text_val):
        return qty
    return round(qty / size, 2) if qty >= size else qty


BARCODE_RE = re.compile(r"^\d{6,}$")
WEIGHT_RE = re.compile(r"ק\W?ג|ק\"ג|ק'ג")


def is_total_text(t):
    flat = re.sub(r"[\s:.'\"|]", "", t)
    if any(w.replace('"', "") in flat for w in TOTAL_WORDS):
        return True
    return fuzzy(flat[:7], "לתשלום") >= 0.6 or fuzzy(flat[:6], "סהכ") >= 0.8


def split_row(r):
    """מוציא מהשורה ברקוד, מחיר ליחידה וכמות (קבלה בעמודות: כמות | תיאור | מחיר | סה"כ)."""
    words, barcode, unit, qty = [], "", None, None
    for i, w in enumerate(r["words"]):
        if BARCODE_RE.match(w):
            barcode = barcode or w
            continue
        if PRICE_RE.match(w) and r["price"] is not None and unit is None and i >= len(r["words"]) - 2:
            unit = to_price(w)
            continue
        words.append(w)
    if words and INT_RE.match(words[0]) and int(words[0]) > 0:
        if unit and r["price"] and abs(int(words[0]) * unit - abs(r["price"])) < 0.05:
            qty = int(words[0])
            words = words[1:]
    text_val = " ".join(w for w in words if len(w) > 1 or HEB_RE.search(w) or w.isdigit()).strip(" |-.,:;")
    return text_val, barcode, unit, qty


def is_weight_row(text_val):
    """'0.450 ק"ג x 8.90' - שורת משקל של מוצר שקיל (המחיר בשורה הזו, השם בשורה שלפניה)."""
    if not WEIGHT_RE.search(text_val) and not re.search(r"\d[.,]\d{3}", text_val):
        return False
    heb = [w for w in text_val.split() if HEB_RE.search(w) and not WEIGHT_RE.search(w) and len(w) > 2]
    return not heb


def parse_receipt(lines, items, learned, unit_prices=None):
    """מוציא מהקבלה רק מוצרים ומחיר סופי לכל מוצר (אחרי הנחות), וסה"כ. פרטי החנות לא נדרשים.
    שורות זהות (קבלה שמדפיסה שורה לכל יחידה) מתאחדות לשורה אחת עם כמות."""
    unit_prices = unit_prices or {}
    rows = ocr_rows(lines)
    byid = {i["_id"]: i for i in items}
    date, total, prods = "", "", []
    pending = None  # שם בלי מחיר, שאולי שורת משקל אחריו משלימה
    last = None
    seen_prices = {}
    for r in rows:
        t = r["text"]
        if r["price"] is not None and r["price"] > 0:
            seen_prices[r["price"]] = seen_prices.get(r["price"], 0) + 1
        if not date:
            m = DATE_RE.search(t)
            if m:
                d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
                y = y + 2000 if y < 100 else y
                if 1 <= d <= 31 and 1 <= mo <= 12:
                    date = f"{y:04d}-{mo:02d}-{d:02d}"
        if total != "":
            continue  # אחרי הסה"כ באים תשלום ומע"מ, לא מוצרים
        if r["price"] is not None and is_total_text(t) and HEB_RE.search(t):
            total = clean_num(r["price"])
            continue
        text_val, barcode, unit, qty = split_row(r)
        if r["price"] is not None and is_weight_row(text_val):
            if pending is not None:
                w = re.findall(r"\d+[.,]\d{3}", text_val)
                last = {"text": pending["text"], "barcode": pending["barcode"], "qty": clean_num(to_price(w[0])) if w else 1,
                        "price": clean_num(r["price"]), "weighed": True}
                prods.append(last)
            pending = None
            continue
        if is_qty_row(r) and last is not None and not last.get("_q") and r["price"] is None:
            last["qty"], _ = qty_from_row(r, last["price"] or None)
            last["_q"] = True
            continue
        if any(w in t for w in SKIP_WORDS):
            pending = last = None  # שורת כמות שאחריה שייכת לשורה שדילגנו עליה
            continue
        if r["price"] is not None and (r["price"] < 0 or any(w in t for w in DISCOUNT_WORDS)):
            dw = {w for w in norm(t).split() if len(w) >= 3 and HEB_RE.search(w)}
            tgt = next((p for p in reversed(prods[-4:]) if dw & set(norm(p["text"]).split())), last)
            if tgt is not None and tgt["price"] != "":
                tgt["price"] = round(tgt["price"] - abs(r["price"]), 2)  # הנחה: מורידים מהמוצר שאליו היא שייכת
            continue
        if not HEB_RE.search(text_val) or len(norm(text_val)) < 3:
            continue
        if r["price"] is None:
            pending = {"text": text_val, "barcode": barcode}
            continue
        pending = None
        if r["price"] < 0.5:
            continue  # פיקדון בודד (0.30) שנקרא משובש
        last = {"text": text_val, "barcode": barcode, "qty": qty or 1, "price": clean_num(r["price"]), "_q": bool(qty)}
        prods.append(last)
    if total == "":
        rep = [p for p, c in seen_prices.items() if c >= 2 and p >= 20]
        if rep:
            total = clean_num(max(rep))  # הסה"כ מודפס כמה פעמים (לתשלום, אשראי, סכום עסקה)
    # איחוד שורות זהות: לפי ברקוד, ואם אין, לפי טקסט דומה
    merged = []
    for p in prods:
        key = p.get("barcode") or norm(p["text"])
        hit = None
        for m in merged:
            if (p.get("barcode") and m.get("barcode") == p["barcode"]) or \
               (not p.get("weighed") and not m.get("weighed") and fuzzy(norm(m["text"]), norm(p["text"])) >= 0.85
                and (not p.get("barcode") or not m.get("barcode"))):
                hit = m
                break
        if hit and not p.get("weighed"):
            hit["qty"] = clean_num(num(hit["qty"]) + num(p["qty"]))
            hit["price"] = round(num(hit["price"]) + num(p["price"]), 2)
            hit["_q"] = True
        else:
            merged.append(dict(p, _key=key))
    res = []
    for ln in merged:
        got_qty = ln.pop("_q", False)
        weighed = ln.pop("weighed", False)
        ln.pop("_key", None)
        ln.pop("barcode", None)
        ln["itemId"] = receipt_match(ln["text"], items, learned) or ""
        if weighed:
            ln["qty"] = 1
        up = unit_prices.get(ln["itemId"])
        q = ln["price"] / up if (not got_qty and up and ln["price"]) else 0
        if q >= 1.5 and abs(q - round(q)) < 0.08:
            ln["qty"] = int(round(q))  # אין שורת כמות: לפי המחיר ליחידת מלאי בקבלות קודמות
        else:
            ln["qty"] = clean_num(pack_qty(ln["text"], ln["qty"], byid.get(ln["itemId"])))
        res.append(ln)
    return {"store": "", "date": date, "total": total, "lines": res}


def learned_matches(db):
    """מקבלות קודמות: איזו שורה הותאמה לאיזה פריט, ומה היה המחיר ליחידת קבלה."""
    learned, prices = {}, {}
    for rec in db.receipts.find({}, {"lines": 1}).sort("ts", -1).limit(300):
        for ln in rec.get("lines") or []:
            k, iid = norm(ln.get("text")), ln.get("itemId")
            if not iid:
                continue
            if k and k not in learned:
                learned[k] = iid
            q, pr = clean_num(ln.get("qty")), clean_num(ln.get("price") or 0)
            if iid not in prices and q > 0 and pr > 0:
                prices[iid] = pr / q
    return learned, prices


def a_parse_receipt(db, s, p, user, ctx):
    items = list(db.inventory.find({"active": True}))
    ids = {i["_id"] for i in items}
    learned, prices = learned_matches(db)
    learned = {k: v for k, v in learned.items() if v in ids}
    return parse_receipt(p.get("lines") or [], items, learned, prices)


def a_apply_receipt(db, s, p, user, ctx):
    """מעדכן את המלאי לפי הקבלה (הוספה אטומית, בלי לדרוס ספירות של אחרים) ושומר את הקבלה."""
    rid = text(p.get("id"), 80) or new_id()
    if db.receipts.find_one({"_id": rid}):
        return out(db.receipts.find_one({"_id": rid}, {"image": 0}))
    applied = []
    for ln in p.get("lines") or []:
        qty = clean_num(ln.get("qty"))
        if not ln.get("itemId") or qty <= 0:
            continue
        doc = db.inventory.find_one_and_update(
            {"_id": ln["itemId"], "active": True},
            {"$inc": {"current": qty, "version": 1}, "$set": {"updatedAt": now_iso(), "updatedBy": user}},
            return_document=ReturnDocument.AFTER)
        if not doc:
            continue
        after = clean_num(doc["current"])
        db.restocks.insert_one({"_id": new_id(), "ts": now_iso(), "user": user, "itemId": doc["_id"], "itemName": doc["name"],
                                "bought": qty, "before": clean_num(after - qty), "after": after,
                                "cost": clean_num(ln["price"]) if str(ln.get("price") or "").strip() else "",
                                "note": "קבלה" + (" " + text(p.get("store"), 60) if p.get("store") else ""), "receiptId": rid})
        applied.append({"itemId": doc["_id"], "name": doc["name"], "qty": qty, "after": after})
    for sid in p.get("shopDone") or []:
        db.shoplist.update_one({"_id": sid}, {"$set": {"done": True, "doneBy": user}})
    img = p.get("image") or ""
    rec = {"_id": rid, "ts": now_iso(), "user": user, "store": text(p.get("store"), 80), "total": p.get("total", ""),
           "lines": p.get("lines") or [], "applied": applied,
           "image": img if img.startswith("data:image/") and len(img) < 3_000_000 else ""}
    db.receipts.insert_one(rec)
    paid = num(p.get("total"))
    if p.get("paidByCard", True) and paid > 0:  # קנייה בכרטיס הנטען: יורדת מהיתרה
        card_add(db, user, "expense", paid, "קבלה" + (": " + text(p.get("note"), 60) if p.get("note") else ""), "rc:" + rid, ref=rid)
    log(db, user, "receipt", f'{len(applied)} items, total {rec["total"]}')
    rec.pop("image")
    return out(rec)


def a_list_receipts(db, s, p, user, ctx):
    return [out(d) for d in db.receipts.find({}, {"image": 0}).sort("ts", -1).limit(20)]


def a_get_receipt_image(db, s, p, user, ctx):
    d = db.receipts.find_one({"_id": p.get("id")}, {"image": 1})
    return {"image": (d or {}).get("image", "")}


# ---------------------------------------------------------------- usage from sales (מה ירד מהמלאי)

def compute_usage(db, evening):
    items = {i["_id"]: i for i in db.inventory.find({"active": True})}
    recipes = {r["_id"]: r for r in db.recipes.find()}
    products = {p["_id"]: p for p in db.products.find()}
    used, unknown = {}, {}
    for s in db.sales.find({"evening": evening, "status": {"$in": ["open", "billed"]}}):
        qty = num(s.get("qty")) or 1
        uses = []
        if s.get("recipeId") and s["recipeId"] in recipes:
            uses = recipes[s["recipeId"]].get("uses") or []
        elif s.get("productId") in products:
            pr = products[s["productId"]]
            if pr.get("recipeId") and pr["recipeId"] in recipes:
                uses = recipes[pr["recipeId"]].get("uses") or []
            else:
                uses = pr.get("uses") or []
        if not uses:
            unknown[s["productName"]] = unknown.get(s["productName"], 0) + qty
            continue
        for u in uses:
            it = items.get(u.get("itemId"))
            if not it:
                continue
            size = num(it.get("size")) or 1
            used[it["_id"]] = used.get(it["_id"], 0) + qty * num(u.get("amount")) / size
    applied = (db.usage.find_one({"_id": evening}) or {}).get("applied", {})
    rows = []
    for iid, units in used.items():
        it = items[iid]
        rows.append({"itemId": iid, "name": it["name"], "unit": it.get("unit", ""), "used": round(units, 2),
                     "applied": round(applied.get(iid, 0), 2), "current": clean_num(it.get("current")),
                     "par": clean_num(it.get("par"))})
    rows.sort(key=lambda r: -r["used"])
    return {"evening": evening, "rows": rows, "unknown": [{"name": k, "qty": clean_num(v)} for k, v in unknown.items()],
            "appliedAt": (db.usage.find_one({"_id": evening}) or {}).get("ts", "")}


def a_usage_preview(db, s, p, user, ctx):
    return compute_usage(db, text(p.get("evening"), 10))


def a_apply_usage(db, s, p, user, ctx):
    """מוריד מהמלאי את מה שנצרך לפי המכירות. אם כבר הופעל לערב הזה, מוריד רק את ההפרש."""
    evening = text(p.get("evening"), 10)
    res = compute_usage(db, evening)
    applied = (db.usage.find_one({"_id": evening}) or {}).get("applied", {})
    new_applied = dict(applied)
    for r in res["rows"]:
        delta = round(r["used"] - applied.get(r["itemId"], 0), 3)
        if abs(delta) < 0.001:
            continue
        doc = db.inventory.find_one_and_update(
            {"_id": r["itemId"]}, {"$inc": {"current": -delta, "version": 1}, "$set": {"updatedAt": now_iso(), "updatedBy": user}},
            return_document=ReturnDocument.AFTER)
        if doc and num(doc["current"]) < 0:
            db.inventory.update_one({"_id": r["itemId"]}, {"$set": {"current": 0}})
        if doc and abs(num(doc["current"]) - round(num(doc["current"]), 2)) > 0:
            db.inventory.update_one({"_id": r["itemId"]}, {"$set": {"current": round(max(0, num(doc["current"])), 2)}})
        new_applied[r["itemId"]] = r["used"]
    db.usage.update_one({"_id": evening}, {"$set": {"applied": new_applied, "ts": now_iso(), "user": user}}, upsert=True)
    log(db, user, "apply usage", evening)
    return compute_usage(db, evening)


# ---------------------------------------------------------------- web push (התראות)

def vapid_keys(db, settings):
    if settings.get("vapid_private"):
        return settings["vapid_private"], settings["vapid_public"]
    from cryptography.hazmat.primitives import serialization
    from py_vapid import Vapid01
    v = Vapid01()
    v.generate_keys()
    priv = v.private_pem().decode()
    pub = base64.urlsafe_b64encode(v.public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)).decode().rstrip("=")
    r = db.settings.find_one_and_update({"_id": "main", "vapid_private": {"$exists": False}},
                                        {"$set": {"vapid_private": priv, "vapid_public": pub}}, return_document=ReturnDocument.AFTER)
    if r is None:
        r = db.settings.find_one({"_id": "main"})
    return r["vapid_private"], r["vapid_public"]


def a_push_key(db, s, p, user, ctx):
    return {"key": vapid_keys(db, s)[1]}


def a_push_subscribe(db, s, p, user, ctx):
    sub = p.get("subscription") or {}
    if not str(sub.get("endpoint", "")).startswith("https://"):
        raise AppError("VALIDATION", "מנוי התראות לא תקין")
    db.pushsubs.update_one({"_id": sub["endpoint"]}, {"$set": {"sub": sub, "user": user, "ts": now_iso()}}, upsert=True)
    return {"ok": True}


def a_push_unsubscribe(db, s, p, user, ctx):
    db.pushsubs.delete_one({"_id": text(p.get("endpoint"), 1000)})
    return {"ok": True}


def send_push(db, settings, title, body, url="/"):
    from pywebpush import WebPushException, webpush
    from py_vapid import Vapid01
    priv, _ = vapid_keys(db, settings)
    # המפתח שמור כ-PEM. pywebpush מפרש מחרוזת כ-DER בבסיס 64 ונכשל ("ASN.1 parsing error"), אז מעבירים לו אובייקט מפתח
    vkey = Vapid01.from_pem(priv.encode())
    sent = 0
    for d in list(db.pushsubs.find()):
        try:
            webpush(d["sub"], json.dumps({"title": title, "body": body, "url": url}, ensure_ascii=False),
                    vapid_private_key=vkey, vapid_claims={"sub": "mailto:bar-app@example.invalid"}, ttl=86400)
            sent += 1
        except WebPushException as e:
            if e.response is not None and e.response.status_code in (404, 410):
                db.pushsubs.delete_one({"_id": d["_id"]})
            else:
                print("push error", repr(e)[:300])
    return sent


def weekly_text(db, settings):
    sh = this_week_shift(db)
    ratio = num(settings.get("LOW_RATIO")) or 0.5
    need = []
    for it in db.inventory.find({"active": True}):
        par, cur = num(it.get("par")), num(it.get("current"))
        if cur < par:
            need.append(f'{it["name"]}: {math.ceil(par - cur - 0.001)} {it.get("unit", "")}'.strip())
    free = [d["text"] + (f' ({d["qty"]})' if d.get("qty") else "") for d in db.shoplist.find({"done": False})]
    lines = [f'{settings.get("BAR_NAME", "בר")} - השבוע']
    if sh:
        d = datetime.strptime(sh["date"], "%Y-%m-%d")
        if sh.get("closed"):
            lines.append(f'{d.day}.{d.month}: סגור' + (f' ({sh["notes"]})' if sh.get("notes") else ""))
        else:
            ppl = ", ".join([x for x in [sh.get("lead")] + sh.get("team", []) if x]) or "עוד לא שובץ"
            lines.append(f'משמרת {d.day}.{d.month}: {ppl}' + (f' · {sh["notes"]}' if sh.get("notes") else ""))
    else:
        lines.append("אין משמרת רשומה השבוע")
    if need or free:
        lines.append("")
        lines.append(f"חסר במלאי ({len(need) + len(free)}):")
        lines += ["• " + x for x in need + free]
    else:
        lines.append("המלאי מלא ✓")
    short = (f'משמרת: {", ".join([x for x in [sh.get("lead")] + sh.get("team", []) if x]) or "לא שובץ"}. ' if sh and not sh.get("closed") else "") + \
            (f"חסרים {len(need) + len(free)} פריטים במלאי" if need or free else "המלאי מלא")
    return "\n".join(lines), short


def a_weekly(db, s, p, user, ctx):
    full, short = weekly_text(db, s)
    return {"text": full, "short": short}


def a_push_test(db, s, p, user, ctx):
    title, body = weekly_push(db, s)
    return {"sent": send_push(db, s, title, body), "title": title, "body": body}


def weekly_push(db, settings):
    """ההתראה של יום ראשון: מי על הבר השבוע, או התראה לכולם כשאין אף אחד."""
    sh = this_week_shift(db)
    bar = settings.get("BAR_NAME", "בר במדבר")
    _, short = weekly_text(db, settings)
    stock = short.split(". ")[-1]
    if sh and sh.get("closed"):
        return f"{bar} - השבוע סגור", (sh.get("notes") or "הבר סגור השבוע")
    if sh and (sh.get("lead") or sh.get("team")):
        d = datetime.strptime(sh["date"], "%Y-%m-%d")
        ppl = ", ".join([x for x in [sh.get("lead")] + sh.get("team", []) if x])
        return f"{bar} - השבוע על הבר", f"{d.day}.{d.month}: {ppl}. {stock}"
    when = ""
    if sh:
        d = datetime.strptime(sh["date"], "%Y-%m-%d")
        when = f" ({d.day}.{d.month})"
    return f"⚠️ {bar} - אין אף אחד השבוע", f"אין אף אחד משובץ על הבר השבוע{when}. מי יכול לקחת? מעדכנים בקובץ המשמרות."


def run_daily_cron(db, settings):
    """רץ כל בוקר: מסנכרן משמרות, וביום ראשון שולח את ההתראה השבועית."""
    res = {}
    try:
        res["sync"] = sync_shifts(db, settings, "cron")
    except AppError as e:
        res["sync"] = {"error": e.message}
    if datetime.now(TZ).weekday() == 6:  # יום ראשון
        title, body = weekly_push(db, settings)
        res["sent"] = send_push(db, settings, title, body)
        log(db, "cron", "weekly push", res["sent"])
    return res


# ---------------------------------------------------------------- כרטיס נטען והנהלת חשבונות בסיסית
# הבר קונה בכרטיס נטען. אין חיבור לכרטיס: טעינה נרשמת בכפתור, קנייה (קבלה מאושרת או הוצאה ידנית)
# מורידה מהיתרה. היתרה = סכום כל התנועות. תנועה לא נמחקת, רק מבוטלת (void), כדי שלא יהיו דריסות.

CARD_TYPES = {"load": 1, "expense": -1, "adjust": 1}


def card_balance(db):
    tot = 0.0
    for m in db.card.find({"void": {"$ne": True}}, {"amount": 1, "type": 1}):
        tot += CARD_TYPES.get(m.get("type"), 0) * num(m.get("amount"))
    return round(tot, 2)


def card_add(db, user, typ, amount, note="", mid=None, ref="", date=""):
    mid = mid or new_id()
    if db.card.find_one({"_id": mid}):
        return db.card.find_one({"_id": mid})
    doc = {"_id": mid, "ts": now_iso(), "date": date or today_str(), "user": user, "type": typ,
           "amount": clean_num(round(amount, 2)), "note": text(note, 120), "ref": ref, "void": False}
    db.card.insert_one(doc)
    log(db, user, "card " + typ, doc["amount"])
    return doc


def a_card_move(db, s, p, user, ctx):
    typ = p.get("type")
    if typ not in ("load", "expense", "setBalance"):
        raise AppError("VALIDATION", "פעולה לא מוכרת")
    amt = num(p.get("amount"))
    if typ == "setBalance":  # היתרה בפועל שונה ממה שבאפליקציה: נרשם תיקון בהפרש
        diff = round(amt - card_balance(db), 2)
        if abs(diff) >= 0.01:
            card_add(db, user, "adjust", diff, p.get("note") or "תיקון יתרה לפי הכרטיס", text(p.get("id"), 80) or None)
    else:
        if amt <= 0:
            raise AppError("VALIDATION", "צריך סכום גדול מאפס")
        card_add(db, user, typ, amt, p.get("note") or "", text(p.get("id"), 80) or None, date=text(p.get("date"), 10))
    return card_state(db)


def a_card_void(db, s, p, user, ctx):
    db.card.update_one({"_id": p.get("id")}, {"$set": {"void": True, "voidBy": user, "voidAt": now_iso()}})
    return card_state(db)


def card_state(db):
    return {"balance": card_balance(db), "moves": [out(m) for m in db.card.find({"void": {"$ne": True}}).sort("ts", -1).limit(15)]}


def month_range(month):
    if not re.match(r"^\d{4}-\d{2}$", month or ""):
        month = today_str()[:7]
    y, m = int(month[:4]), int(month[5:])
    end = f"{y + (m == 12):04d}-{(m % 12) + 1:02d}-01"
    return month, f"{month}-01", end


def a_month_report(db, s, p, user, ctx):
    """תשקיף חודשי: הכנסות מחיובי בר, הוצאות (קניות בכרטיס) ומאזן."""
    month, start, end = month_range(p.get("month"))
    sales = list(db.sales.find({"evening": {"$gte": start, "$lt": end}, "status": {"$in": ["open", "billed"]}}))
    income = round(sum(num(x.get("total")) for x in sales), 2)
    billed = round(sum(num(x.get("total")) for x in sales if x.get("status") == "billed"), 2)
    by_ev, by_prod = {}, {}
    for x in sales:
        by_ev[x["evening"]] = round(by_ev.get(x["evening"], 0) + num(x.get("total")), 2)
        k = x.get("productName") or "אחר"
        e = by_prod.setdefault(k, {"name": k, "qty": 0, "total": 0})
        e["qty"] = clean_num(num(e["qty"]) + num(x.get("qty")))
        e["total"] = round(e["total"] + num(x.get("total")), 2)
    moves = list(db.card.find({"void": {"$ne": True}, "date": {"$gte": start, "$lt": end}}).sort("ts", 1))
    expenses = [out(m) for m in moves if m.get("type") == "expense"]
    loads = round(sum(num(m.get("amount")) for m in moves if m.get("type") == "load"), 2)
    exp_total = round(sum(num(m["amount"]) for m in expenses), 2)
    return {"month": month, "income": income, "billed": billed, "open": round(income - billed, 2),
            "evenings": [{"date": k, "total": v} for k, v in sorted(by_ev.items())],
            "products": sorted(by_prod.values(), key=lambda e: -e["total"])[:25],
            "expenses": expenses, "expenseTotal": exp_total, "loads": loads,
            "net": round(income - exp_total, 2), "balance": card_balance(db)}


def a_family_report(db, s, p, user, ctx):
    """דוח למשפחה: כל מה שחויב בחודש על שם שמכיל את מה שחיפשו (גם קונים לערב בלבד וכל היישובים)."""
    month, start, end = month_range(p.get("month"))
    q = norm(p.get("q"))
    if len(q) < 2:
        raise AppError("VALIDATION", "צריך לפחות שתי אותיות מהשם")
    words = q.split()
    people = {}
    for x in db.sales.find({"evening": {"$gte": start, "$lt": end}, "status": {"$in": ["open", "billed"]}}).sort("ts", 1):
        hay = " " + norm(f'{x.get("memberName", "")} {x.get("memberAccount", "")}')
        if not all((" " + w) in hay or (len(w) > 2 and w in hay) for w in words):
            continue
        k = x.get("memberId") or x.get("memberName")
        e = people.setdefault(k, {"memberId": x.get("memberId"), "name": x.get("memberName", ""), "yishuv": x.get("memberYishuv", ""),
                                  "account": x.get("memberAccount", ""), "guest": str(x.get("memberId", "")).startswith("guest:"),
                                  "lines": [], "total": 0})
        e["lines"].append({"date": x["evening"], "product": x.get("productName"), "qty": x.get("qty"),
                           "total": x.get("total"), "status": x.get("status")})
        e["total"] = round(e["total"] + num(x.get("total")), 2)
    return {"month": month, "people": sorted(people.values(), key=lambda e: e["name"])}


FEATURE_ACTIONS = {
    "saveShift": a_save_shift, "deleteShift": a_delete_shift, "importShifts": a_import_shifts,
    "addShop": a_add_shop, "toggleShop": a_toggle_shop, "clearShop": a_clear_shop,
    "parseReceipt": a_parse_receipt, "applyReceipt": a_apply_receipt, "listReceipts": a_list_receipts,
    "getReceiptImage": a_get_receipt_image,
    "usagePreview": a_usage_preview, "applyUsage": a_apply_usage,
    "pushKey": a_push_key, "pushSubscribe": a_push_subscribe, "pushUnsubscribe": a_push_unsubscribe,
    "pushTest": a_push_test, "weekly": a_weekly, "syncShifts": a_sync_shifts,
    "cardMove": a_card_move, "cardVoid": a_card_void, "monthReport": a_month_report, "familyReport": a_family_report,
    "saveStaff": a_save_staff, "importMembers": a_import_members, "deleteStaff": a_delete_staff, "setShiftGroup": a_set_shift_group,
}


def bootstrap_extra(db, s):
    maybe_sync_shifts(db, s)
    return {"shifts": shifts_window(db), "thisWeek": this_week_shift(db),
            "staff": [out(d) for d in db.staff.find({"active": True}).sort("name", 1)],
            "shoplist": [out(d) for d in db.shoplist.find().sort("ts", 1)],
            "receipts": [out(d) for d in db.receipts.find({}, {"image": 0}).sort("ts", -1).limit(10)],
            "card": card_state(db)}


ACTIONS = {
    "bootstrap": a_bootstrap,
    "recipesArchive": lambda db, s, p, user: {"recipes": [out(r) for r in db.recipes_archive.find()]},
    "saveRecipe": a_save_recipe, "deleteRecipe": deactivate("recipes"),
    "saveItem": a_save_item, "deleteItem": deactivate("inventory"),
    "setCount": a_set_count, "restock": a_restock,
    "saveProduct": a_save_product, "deleteProduct": deactivate("products"),
    "saveMember": a_save_member,
    "addSale": a_add_sale, "voidSale": a_void_sale,
    "billingPreview": a_billing_preview, "createBilling": a_create_billing, "getBilling": a_get_billing,
    "saveSettings": a_save_settings,
}


def handle(req, ip="", ctx=None):
    ctx = ctx or {}
    db = get_db()
    settings = migrate(db, ensure_setup(db))
    action = req.get("action")
    payload = req.get("payload") or {}
    if action == "login":
        return login(db, settings, payload, ip)
    user = verify(settings, req.get("token"))
    if action in FEATURE_ACTIONS:
        return FEATURE_ACTIONS[action](db, settings, payload, user, ctx)
    fn = ACTIONS.get(action)
    if not fn:
        raise AppError("BAD_ACTION", f"פעולה לא מוכרת: {action}")
    return fn(db, settings, payload, user)


@app.post("/api")
async def api(request: Request):
    try:
        req = await request.json()
        ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "")).split(",")[0].strip()
        ctx = {"oidc": request.headers.get("x-vercel-oidc-token", "")}
        return JSONResponse({"ok": True, "data": handle(req, ip, ctx)})
    except AppError as e:
        return JSONResponse({"ok": False, "error": e.message, "code": e.code, "current": e.current})
    except Exception as e:  # noqa: BLE001
        print("ERROR", repr(e))
        return JSONResponse({"ok": False, "error": "שגיאה בשרת, נסו שוב", "code": "ERROR"}, status_code=500)


@app.get("/api/cron/weekly")
def cron_weekly(request: Request):
    """Vercel Cron, כל בוקר: סנכרון משמרות, וביום ראשון התראה למי שהפעיל התראות."""
    secret = os.environ.get("CRON_SECRET", "")
    if not secret or request.headers.get("authorization") != f"Bearer {secret}":
        return JSONResponse({"ok": False}, status_code=401)
    db = get_db()
    settings = migrate(db, ensure_setup(db))
    return {"ok": True, **run_daily_cron(db, settings)}


@app.get("/api/health")
def health():
    return {"ok": True, "version": APP_VERSION}
