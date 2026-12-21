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
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pymongo import MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError

APP_VERSION = "2.1.0"
TZ = ZoneInfo("Asia/Jerusalem")
SEED = json.loads((Path(__file__).parent / "seed.json").read_text(encoding="utf-8"))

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

PUBLIC_SETTINGS = ["BAR_NAME", "SECRETARIAT_EMAIL", "RESTOCK_OWNER", "LOW_RATIO"]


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
    return upsert(db, "recipes", r, user, ["name", "category", "glass", "ingredients", "method", "garnish", "tags", "uses"])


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
    if not m.get("id"):
        same = db.members.find_one({"active": True, "name": name, "account": text(m.get("account"), 40)})
        if same:
            return out(same)
    return upsert(db, "members", dict(m, name=name), user, ["name", "account", "phone"])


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
    member = db.members.find_one({"_id": p.get("memberId")})
    if not member:
        raise AppError("NOT_FOUND", "הקונה לא נמצא")
    if p.get("productId"):
        prod = db.products.find_one({"_id": p["productId"]})
        if not prod:
            raise AppError("NOT_FOUND", "המוצר לא נמצא")
        pid, pname, price = prod["_id"], prod["name"], num(prod.get("price"))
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
        r = by.setdefault(x["memberId"], {"memberId": x["memberId"], "name": x["memberName"],
                                          "account": x.get("memberAccount", ""), "total": 0, "lines": 0, "items": {}})
        r["total"] += num(x["total"])
        r["lines"] += 1
        r["items"][x["productName"]] = r["items"].get(x["productName"], 0) + num(x["qty"])
    rows = []
    for r in by.values():
        r["total"] = clean_num(round(r["total"], 2))
        r["detail"] = ", ".join(f"{k} x{clean_num(v)}" for k, v in r["items"].items())
        del r["items"]
        rows.append(r)
    rows.sort(key=lambda r: r["name"])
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

SCHEMA_VERSION = 2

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
    res = db.settings.find_one_and_update({"_id": "main", "schema": {"$ne": SCHEMA_VERSION}},
                                          {"$set": {"schema": SCHEMA_VERSION}}, return_document=ReturnDocument.AFTER)
    if res is None:  # מישהו אחר כבר מריץ את ההגירה
        return db.settings.find_one({"_id": "main"})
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

RECEIPT_PROMPT = """זו תמונה של קבלה מקנייה לבר קהילתי. קרא את כל שורות המוצרים.
להלן פריטי המלאי של הבר (מזהה | שם | יחידת מלאי):
{items}

החזר JSON בלבד, בלי טקסט נוסף, במבנה:
{{"store": "שם החנות או ריק", "date": "YYYY-MM-DD או ריק", "total": מספר או null,
 "lines": [{{"text": "שם המוצר כפי שכתוב בקבלה", "qty": כמות שנקנתה ביחידות המלאי, "price": סכום השורה או null, "itemId": "מזהה פריט המלאי המתאים או null"}}]}}

כללים: התאם כל שורה לפריט מלאי רק אם ברור שזה אותו מוצר (גם אם המותג שונה, למשל "ג'ין" כללי לפריט ג'ין).
כמות ביחידות המלאי: בירות לפי מארזים (מארז 6 = 1), טוניק לפי פחיות, אלכוהול ומיצים לפי בקבוקים.
מוצרים שאינם במלאי (קרח, כוסות, אוכל) החזר עם itemId null. אל תמציא שורות שלא מופיעות."""


def call_ai(ctx, content):
    token = ctx.get("oidc") or os.environ.get("AI_GATEWAY_API_KEY") or os.environ.get("VERCEL_OIDC_TOKEN")
    if not token:
        raise AppError("SETUP", "סריקת קבלות לא זמינה כרגע (אין חיבור לשירות ה-AI)")
    body = {"model": os.environ.get("RECEIPT_MODEL", "anthropic/claude-sonnet-5"), "max_tokens": 3000,
            "messages": [{"role": "user", "content": content}]}
    req = urllib.request.Request("https://ai-gateway.vercel.sh/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=55) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        print("AI error", e.code, e.read()[:500])
        raise AppError("AI", "שירות סריקת הקבלות לא זמין כרגע. אפשר לעדכן ידנית.")
    return data["choices"][0]["message"]["content"]


def parse_json(textval):
    m = re.search(r"\{.*\}", textval, re.S)
    if not m:
        raise AppError("AI", "לא הצלחתי לקרוא את הקבלה. נסו צילום חד יותר.")
    return json.loads(m.group(0))


def a_scan_receipt(db, s, p, user, ctx):
    img = p.get("image") or ""
    if not img.startswith("data:image/") or len(img) > 4_500_000:
        raise AppError("VALIDATION", "התמונה לא תקינה או גדולה מדי")
    items = list(db.inventory.find({"active": True}))
    listing = "\n".join(f'{i["_id"]} | {i["name"]} | {i.get("unit", "")}' for i in items)
    raw = call_ai(ctx, [{"type": "text", "text": RECEIPT_PROMPT.format(items=listing)},
                        {"type": "image_url", "image_url": {"url": img}}])
    data = parse_json(raw)
    ids = {i["_id"] for i in items}
    lines = []
    for ln in data.get("lines") or []:
        iid = ln.get("itemId") if ln.get("itemId") in ids else None
        lines.append({"text": text(ln.get("text"), 120), "qty": clean_num(ln.get("qty") or 1),
                      "price": clean_num(ln["price"]) if ln.get("price") not in (None, "") else "", "itemId": iid or ""})
    return {"store": text(data.get("store"), 80), "date": text(data.get("date"), 10),
            "total": clean_num(data["total"]) if data.get("total") not in (None, "") else "", "lines": lines}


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
    priv, _ = vapid_keys(db, settings)
    sent = 0
    for d in list(db.pushsubs.find()):
        try:
            webpush(d["sub"], json.dumps({"title": title, "body": body, "url": url}, ensure_ascii=False),
                    vapid_private_key=priv, vapid_claims={"sub": "mailto:bar-app@example.invalid"}, ttl=86400)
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
    full, short = weekly_text(db, s)
    return {"sent": send_push(db, s, "בר במדבר - השבוע", short)}


def run_weekly_cron(db, settings):
    full, short = weekly_text(db, settings)
    n = send_push(db, settings, "בר במדבר - תחילת שבוע", short)
    log(db, "cron", "weekly push", n)
    return {"sent": n}


FEATURE_ACTIONS = {
    "saveShift": a_save_shift, "deleteShift": a_delete_shift, "importShifts": a_import_shifts,
    "addShop": a_add_shop, "toggleShop": a_toggle_shop, "clearShop": a_clear_shop,
    "scanReceipt": a_scan_receipt, "applyReceipt": a_apply_receipt, "listReceipts": a_list_receipts,
    "getReceiptImage": a_get_receipt_image,
    "usagePreview": a_usage_preview, "applyUsage": a_apply_usage,
    "pushKey": a_push_key, "pushSubscribe": a_push_subscribe, "pushUnsubscribe": a_push_unsubscribe,
    "pushTest": a_push_test, "weekly": a_weekly,
}


def bootstrap_extra(db, s):
    return {"shifts": shifts_window(db), "thisWeek": this_week_shift(db),
            "shoplist": [out(d) for d in db.shoplist.find().sort("ts", 1)],
            "receipts": [out(d) for d in db.receipts.find({}, {"image": 0}).sort("ts", -1).limit(10)]}


ACTIONS = {
    "bootstrap": a_bootstrap,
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
    """Vercel Cron: תחילת כל שבוע שולח התראה למי שהפעיל התראות."""
    secret = os.environ.get("CRON_SECRET", "")
    if not secret or request.headers.get("authorization") != f"Bearer {secret}":
        return JSONResponse({"ok": False}, status_code=401)
    db = get_db()
    settings = migrate(db, ensure_setup(db))
    return {"ok": True, **run_weekly_cron(db, settings)}


@app.get("/api/health")
def health():
    return {"ok": True, "version": APP_VERSION}
