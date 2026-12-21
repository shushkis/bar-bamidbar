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
import os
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

APP_VERSION = "2.0.0"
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
        if f in obj and obj[f] is not None:
            vals[f] = clean_num(obj[f]) if f in numeric and str(obj[f]).strip() != "" else (
                "" if f in numeric else text(obj[f]))
    if obj.get("id"):
        return versioned_update(db, coll, obj["id"], obj.get("version"), {"$set": vals}, user)
    doc = {f: "" for f in fields}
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
    }


def a_save_recipe(db, s, p, user):
    r = p.get("recipe") or {}
    if not text(r.get("name")):
        raise AppError("VALIDATION", "חסר שם לקוקטייל")
    return upsert(db, "recipes", r, user, ["name", "category", "glass", "ingredients", "method", "garnish", "tags"])


def a_save_item(db, s, p, user):
    it = p.get("item") or {}
    if not text(it.get("name")):
        raise AppError("VALIDATION", "חסר שם לפריט")
    fields = ["name", "category", "unit", "par", "min", "notes"] + ([] if it.get("id") else ["current"])
    return upsert(db, "inventory", it, user, fields, numeric=("par", "min", "current"))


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
    return upsert(db, "products", pr, user, ["name", "category", "price"], numeric=("price",))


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
    qty = num(p.get("qty")) or 1
    sale = {"_id": sid, "ts": now_iso(), "evening": text(p.get("evening"), 10) or today_str(),
            "memberId": member["_id"], "memberName": member["name"], "memberAccount": member.get("account", ""),
            "productId": pid, "productName": pname, "qty": clean_num(qty), "unitPrice": clean_num(price),
            "total": clean_num(round(qty * price, 2)), "user": user, "status": "open", "batchId": ""}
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


def handle(req, ip=""):
    db = get_db()
    settings = ensure_setup(db)
    action = req.get("action")
    payload = req.get("payload") or {}
    if action == "login":
        return login(db, settings, payload, ip)
    user = verify(settings, req.get("token"))
    fn = ACTIONS.get(action)
    if not fn:
        raise AppError("BAD_ACTION", f"פעולה לא מוכרת: {action}")
    return fn(db, settings, payload, user)


@app.post("/api")
async def api(request: Request):
    try:
        req = await request.json()
        ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "")).split(",")[0].strip()
        return JSONResponse({"ok": True, "data": handle(req, ip)})
    except AppError as e:
        return JSONResponse({"ok": False, "error": e.message, "code": e.code, "current": e.current})
    except Exception as e:  # noqa: BLE001
        print("ERROR", repr(e))
        return JSONResponse({"ok": False, "error": "שגיאה בשרת, נסו שוב", "code": "ERROR"}, status_code=500)


@app.get("/api/health")
def health():
    return {"ok": True, "version": APP_VERSION}
