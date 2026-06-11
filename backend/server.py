from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request, Query, status
from fastapi.responses import StreamingResponse
from fastapi.security import OAuth2PasswordBearer
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import io
import csv
import uuid
import logging
import bcrypt
import jwt as pyjwt
from pathlib import Path
from pydantic import BaseModel, Field, EmailStr
from typing import List, Optional, Literal
from datetime import datetime, timezone, timedelta
from openpyxl import Workbook

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

mongo_url = os.environ["MONGO_URL"]
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ["DB_NAME"]]

JWT_SECRET = os.environ.get("JWT_SECRET", "owmp-default-secret-change-in-prod")
JWT_ALG = "HS256"
JWT_EXP_HOURS = 24 * 7
MOCK_OTP = os.environ.get("MOCK_OTP", "123456")
DEFAULT_ADMIN_EMAIL = os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@orientpumps.com")
DEFAULT_ADMIN_PASSWORD = os.environ.get("DEFAULT_ADMIN_PASSWORD", "Admin@123")

app = FastAPI()
api = APIRouter(prefix="/api")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

# ---------- helpers ----------
def utc_now():
    return datetime.now(timezone.utc)

def hash_password(pwd: str) -> str:
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()

def verify_password(pwd: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pwd.encode(), hashed.encode())
    except Exception:
        return False

def make_token(sub: str, role: str, extra: dict | None = None) -> str:
    payload = {
        "sub": sub,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXP_HOURS),
        "iat": datetime.now(timezone.utc),
    }
    if extra:
        payload.update(extra)
    return pyjwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/admin/login", auto_error=False)

async def get_current_user(token: Optional[str] = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
        return payload
    except pyjwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except pyjwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

async def require_admin(user=Depends(get_current_user)):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user

async def require_dealer(user=Depends(get_current_user)):
    if user.get("role") != "dealer":
        raise HTTPException(status_code=403, detail="Dealer only")
    return user

async def audit(user_id: str, role: str, action: str, ip: str, meta: dict | None = None):
    await db.audit_logs.insert_one({
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "role": role,
        "action": action,
        "ip_address": ip,
        "timestamp": utc_now().isoformat(),
        "meta": meta or {},
    })

# ---------- Models ----------
class AdminLogin(BaseModel):
    email: EmailStr
    password: str

class ChangePassword(BaseModel):
    current_password: str
    new_password: str

class DealerCreate(BaseModel):
    name: str
    mobile: str
    address: Optional[str] = ""
    city: Optional[str] = ""
    state: Optional[str] = ""

class DealerUpdate(BaseModel):
    name: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    status: Optional[Literal["active", "inactive"]] = None

class DealerLoginRequest(BaseModel):
    mobile: str

class DealerOtpVerify(BaseModel):
    mobile: str
    otp: str

class WarrantyCreate(BaseModel):
    serial_number: str
    pump_model: str
    customer_name: Optional[str] = ""
    customer_mobile: Optional[str] = ""
    customer_address: Optional[str] = ""

class ReplacementCreate(BaseModel):
    original_serial_number: str
    new_serial_number: str
    reason: Optional[str] = ""

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    user: dict

# ---------- Startup ----------
@app.on_event("startup")
async def startup():
    await db.admins.create_index("email", unique=True)
    await db.dealers.create_index("mobile", unique=True)
    await db.dealers.create_index("dealer_code", unique=True)
    await db.warranties.create_index("serial_number", unique=True)
    await db.replacements.create_index("replacement_serial_number")
    # Defensive: drop legacy bad index from earlier schema versions
    try:
        await db.replacements.drop_index("new_serial_number_1")
        logger.info("Dropped legacy replacements.new_serial_number_1 index")
    except Exception:
        pass

    existing = await db.admins.find_one({"email": DEFAULT_ADMIN_EMAIL})
    if not existing:
        await db.admins.insert_one({
            "id": str(uuid.uuid4()),
            "name": "Super Admin",
            "email": DEFAULT_ADMIN_EMAIL,
            "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD),
            "created_at": utc_now().isoformat(),
        })
        logger.info(f"Seeded default admin: {DEFAULT_ADMIN_EMAIL}")

    # Seed a demo dealer
    demo_mobile = "9999900001"
    if not await db.dealers.find_one({"mobile": demo_mobile}):
        await db.dealers.insert_one({
            "id": str(uuid.uuid4()),
            "dealer_code": "ORI-D001",
            "name": "Demo Dealer",
            "mobile": demo_mobile,
            "address": "Demo Address",
            "city": "Mumbai",
            "state": "Maharashtra",
            "status": "active",
            "created_at": utc_now().isoformat(),
        })

@app.on_event("shutdown")
async def shutdown():
    client.close()

# ---------- Auth: Admin ----------
@api.post("/admin/login", response_model=TokenResponse)
async def admin_login(body: AdminLogin, request: Request):
    admin = await db.admins.find_one({"email": body.email}, {"_id": 0})
    if not admin or not verify_password(body.password, admin["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = make_token(admin["id"], "admin", {"email": admin["email"]})
    await audit(admin["id"], "admin", "admin_login", request.client.host)
    return TokenResponse(access_token=token, role="admin", user={
        "id": admin["id"], "name": admin["name"], "email": admin["email"],
    })

@api.post("/admin/change-password")
async def admin_change_password(body: ChangePassword, request: Request, user=Depends(require_admin)):
    admin = await db.admins.find_one({"id": user["sub"]})
    if not admin or not verify_password(body.current_password, admin["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password incorrect")
    await db.admins.update_one({"id": user["sub"]}, {"$set": {"password_hash": hash_password(body.new_password)}})
    await audit(user["sub"], "admin", "change_password", request.client.host)
    return {"message": "Password updated"}

@api.get("/admin/me")
async def admin_me(user=Depends(require_admin)):
    admin = await db.admins.find_one({"id": user["sub"]}, {"_id": 0, "password_hash": 0})
    return admin

# ---------- Auth: Dealer ----------
@api.post("/dealer/request-otp")
async def dealer_request_otp(body: DealerLoginRequest):
    dealer = await db.dealers.find_one({"mobile": body.mobile})
    if not dealer:
        raise HTTPException(status_code=404, detail="Dealer not registered. Contact admin.")
    if dealer.get("status") != "active":
        raise HTTPException(status_code=403, detail="Dealer account inactive")
    # Mock OTP: return success with hint
    return {"message": "OTP sent successfully", "mock_otp_hint": f"Use {MOCK_OTP} for testing"}

@api.post("/dealer/verify-otp", response_model=TokenResponse)
async def dealer_verify_otp(body: DealerOtpVerify, request: Request):
    if body.otp != MOCK_OTP:
        raise HTTPException(status_code=400, detail="Invalid OTP")
    dealer = await db.dealers.find_one({"mobile": body.mobile}, {"_id": 0})
    if not dealer:
        raise HTTPException(status_code=404, detail="Dealer not found")
    if dealer.get("status") != "active":
        raise HTTPException(status_code=403, detail="Dealer account inactive")
    token = make_token(dealer["id"], "dealer", {"mobile": dealer["mobile"]})
    await audit(dealer["id"], "dealer", "dealer_login", request.client.host)
    return TokenResponse(access_token=token, role="dealer", user={
        "id": dealer["id"], "name": dealer["name"], "mobile": dealer["mobile"],
        "dealer_code": dealer["dealer_code"], "city": dealer.get("city", ""),
    })

@api.get("/dealer/me")
async def dealer_me(user=Depends(require_dealer)):
    dealer = await db.dealers.find_one({"id": user["sub"]}, {"_id": 0})
    return dealer

# ---------- Dealer Management (Admin) ----------
async def next_dealer_code() -> str:
    count = await db.dealers.count_documents({})
    return f"ORI-D{(count + 1):03d}"

@api.post("/admin/dealers")
async def create_dealer(body: DealerCreate, request: Request, user=Depends(require_admin)):
    if await db.dealers.find_one({"mobile": body.mobile}):
        raise HTTPException(status_code=400, detail="Dealer with this mobile already exists")
    dealer = {
        "id": str(uuid.uuid4()),
        "dealer_code": await next_dealer_code(),
        "name": body.name,
        "mobile": body.mobile,
        "address": body.address,
        "city": body.city,
        "state": body.state,
        "status": "active",
        "created_at": utc_now().isoformat(),
    }
    await db.dealers.insert_one(dealer)
    await audit(user["sub"], "admin", "create_dealer", request.client.host, {"dealer_id": dealer["id"]})
    dealer.pop("_id", None)
    return dealer

@api.get("/admin/dealers")
async def list_dealers(user=Depends(require_admin)):
    dealers = await db.dealers.find({}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    # Attach counts
    for d in dealers:
        d["total_registrations"] = await db.warranties.count_documents({"dealer_id": d["id"]})
        d["total_replacements"] = await db.replacements.count_documents({"dealer_id": d["id"]})
    return dealers

@api.patch("/admin/dealers/{dealer_id}")
async def update_dealer(dealer_id: str, body: DealerUpdate, request: Request, user=Depends(require_admin)):
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    result = await db.dealers.update_one({"id": dealer_id}, {"$set": updates})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Dealer not found")
    await audit(user["sub"], "admin", "update_dealer", request.client.host, {"dealer_id": dealer_id, "updates": updates})
    dealer = await db.dealers.find_one({"id": dealer_id}, {"_id": 0})
    return dealer

@api.delete("/admin/dealers/{dealer_id}")
async def delete_dealer(dealer_id: str, request: Request, user=Depends(require_admin)):
    result = await db.dealers.delete_one({"id": dealer_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Dealer not found")
    await audit(user["sub"], "admin", "delete_dealer", request.client.host, {"dealer_id": dealer_id})
    return {"message": "Dealer deleted"}

# ---------- Warranties ----------
def calc_warranty(reg_date: datetime, months: int):
    start = reg_date
    end = start + timedelta(days=30 * months)
    return start, end

def warranty_status(end_iso: str) -> str:
    end_dt = datetime.fromisoformat(end_iso)
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    if end_dt < utc_now():
        return "expired"
    return "active"

@api.post("/warranties")
async def register_warranty(body: WarrantyCreate, request: Request, user=Depends(get_current_user)):
    # Both admin and dealer can register
    role = user["role"]
    dealer_id = user["sub"] if role == "dealer" else None
    dealer_name = None
    if role == "dealer":
        dealer = await db.dealers.find_one({"id": dealer_id})
        if not dealer or dealer.get("status") != "active":
            raise HTTPException(status_code=403, detail="Dealer inactive")
        dealer_name = dealer["name"]

    serial = body.serial_number.strip()
    if not serial.isdigit():
        raise HTTPException(status_code=400, detail="Serial Number must contain numbers only.")
    if await db.warranties.find_one({"serial_number": serial}):
        raise HTTPException(status_code=400, detail="Warranty already registered for this serial number.")

    months = 12
    reg = utc_now()
    start, end = calc_warranty(reg, months)
    record = {
        "id": str(uuid.uuid4()),
        "serial_number": serial,
        "pump_model": body.pump_model,
        "customer_name": body.customer_name,
        "customer_mobile": body.customer_mobile,
        "customer_address": body.customer_address,
        "dealer_id": dealer_id,
        "dealer_name": dealer_name,
        "registration_date": reg.isoformat(),
        "warranty_start": start.isoformat(),
        "warranty_end": end.isoformat(),
        "warranty_months": months,
        "status": "active",  # active | replaced | replacement_unit | expired
        "linked_replacement_serial": None,
        "original_serial": None,
        "created_at": reg.isoformat(),
    }
    await db.warranties.insert_one(record)
    await audit(user["sub"], role, "register_warranty", request.client.host, {"serial": serial})
    record.pop("_id", None)
    return record

@api.get("/warranties/search")
async def search_warranty(q: str = Query(..., min_length=1), user=Depends(get_current_user)):
    q = q.strip()
    query = {"$or": [
        {"serial_number": q.upper()},
        {"customer_mobile": q},
        {"customer_name": {"$regex": q, "$options": "i"}},
    ]}
    results = await db.warranties.find(query, {"_id": 0}).limit(50).to_list(50)
    for r in results:
        if r["status"] not in ("replaced", "replacement_unit"):
            r["status"] = warranty_status(r["warranty_end"])
        end_dt = datetime.fromisoformat(r["warranty_end"])
        if end_dt.tzinfo is None:
            end_dt = end_dt.replace(tzinfo=timezone.utc)
        r["remaining_days"] = max(0, (end_dt - utc_now()).days)
    return results

@api.get("/warranties")
async def list_warranties(
    dealer_id: Optional[str] = None,
    pump_model: Optional[str] = None,
    status_f: Optional[str] = Query(None, alias="status"),
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    user=Depends(get_current_user),
):
    query: dict = {}
    if user["role"] == "dealer":
        query["dealer_id"] = user["sub"]
    elif dealer_id:
        query["dealer_id"] = dealer_id
    if pump_model:
        query["pump_model"] = {"$regex": pump_model, "$options": "i"}
    if date_from or date_to:
        rng = {}
        if date_from:
            rng["$gte"] = date_from
        if date_to:
            rng["$lte"] = date_to
        query["registration_date"] = rng

    items = await db.warranties.find(query, {"_id": 0}).sort("registration_date", -1).to_list(1000)
    for r in items:
        if r["status"] not in ("replaced", "replacement_unit"):
            r["status"] = warranty_status(r["warranty_end"])
    if status_f:
        items = [r for r in items if r["status"] == status_f]
    return items

# ---------- Replacements ----------
@api.post("/replacements")
async def create_replacement(body: ReplacementCreate, request: Request, user=Depends(get_current_user)):
    role = user["role"]
    dealer_id = user["sub"] if role == "dealer" else None
    dealer_name = None
    if role == "dealer":
        dealer = await db.dealers.find_one({"id": dealer_id})
        if not dealer or dealer.get("status") != "active":
            raise HTTPException(status_code=403, detail="Dealer inactive")
        dealer_name = dealer["name"]

    orig_serial = body.original_serial_number.strip()
    new_serial = body.new_serial_number.strip()
    if not orig_serial.isdigit() or not new_serial.isdigit():
        raise HTTPException(status_code=400, detail="Serial Number must contain numbers only.")
    if orig_serial == new_serial:
        raise HTTPException(status_code=400, detail="Original and replacement serial must differ")

    original = await db.warranties.find_one({"serial_number": orig_serial})
    if not original:
        raise HTTPException(status_code=404, detail="Original warranty not found")
    if original["status"] == "replaced":
        raise HTTPException(status_code=400, detail="This pump has already been replaced")

    end_dt = datetime.fromisoformat(original["warranty_end"])
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    now = utc_now()
    if end_dt < now:
        raise HTTPException(status_code=400, detail="Original warranty has expired")

    if await db.warranties.find_one({"serial_number": new_serial}):
        raise HTTPException(status_code=400, detail="Replacement serial number already exists")

    remaining_days = (end_dt - now).days

    # Create replacement unit warranty record
    replacement_record = {
        "id": str(uuid.uuid4()),
        "serial_number": new_serial,
        "pump_model": original["pump_model"],
        "customer_name": original["customer_name"],
        "customer_mobile": original["customer_mobile"],
        "customer_address": original["customer_address"],
        "dealer_id": dealer_id or original["dealer_id"],
        "dealer_name": dealer_name or original["dealer_name"],
        "registration_date": now.isoformat(),
        "warranty_start": now.isoformat(),
        "warranty_end": end_dt.isoformat(),
        "warranty_months": original["warranty_months"],
        "status": "replacement_unit",
        "linked_replacement_serial": None,
        "original_serial": orig_serial,
        "created_at": now.isoformat(),
    }
    # Create replacement unit warranty record + update original + replacement record
    # If any step fails, rollback partial state to keep DB consistent.
    try:
        await db.warranties.insert_one(replacement_record)
        await db.warranties.update_one(
            {"serial_number": orig_serial},
            {"$set": {"status": "replaced", "linked_replacement_serial": new_serial}},
        )
        rep_doc = {
            "id": str(uuid.uuid4()),
            "original_serial_number": orig_serial,
            "replacement_serial_number": new_serial,
            "replacement_date": now.isoformat(),
            "remaining_warranty_days": remaining_days,
            "dealer_id": dealer_id or original["dealer_id"],
            "dealer_name": dealer_name or original["dealer_name"],
            "reason": body.reason or "",
            "created_at": now.isoformat(),
        }
        await db.replacements.insert_one(rep_doc)
    except Exception as e:
        # Rollback: remove the replacement_unit warranty and restore original status
        await db.warranties.delete_one({"serial_number": new_serial, "status": "replacement_unit"})
        await db.warranties.update_one(
            {"serial_number": orig_serial},
            {"$set": {"status": original.get("status", "active"), "linked_replacement_serial": original.get("linked_replacement_serial")}},
        )
        logger.exception("Replacement failed, rolled back: %s", e)
        raise HTTPException(status_code=500, detail=f"Replacement failed: {str(e)}")
    await audit(user["sub"], role, "create_replacement", request.client.host,
                {"orig": orig_serial, "new": new_serial})
    rep_doc.pop("_id", None)
    replacement_record.pop("_id", None)
    return {"replacement": rep_doc, "new_warranty": replacement_record, "remaining_days": remaining_days}

@api.get("/replacements")
async def list_replacements(
    dealer_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    user=Depends(get_current_user),
):
    query: dict = {}
    if user["role"] == "dealer":
        query["dealer_id"] = user["sub"]
    elif dealer_id:
        query["dealer_id"] = dealer_id
    if date_from or date_to:
        rng = {}
        if date_from:
            rng["$gte"] = date_from
        if date_to:
            rng["$lte"] = date_to
        query["replacement_date"] = rng
    items = await db.replacements.find(query, {"_id": 0}).sort("replacement_date", -1).to_list(1000)
    return items

# ---------- Dashboard Stats ----------
@api.get("/stats/dashboard")
async def dashboard_stats(user=Depends(get_current_user)):
    role = user["role"]
    base_w: dict = {}
    base_r: dict = {}
    if role == "dealer":
        base_w["dealer_id"] = user["sub"]
        base_r["dealer_id"] = user["sub"]

    now = utc_now()
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0).isoformat()

    total_dealers = await db.dealers.count_documents({}) if role == "admin" else 0
    total_pumps = await db.warranties.count_documents(base_w)
    replaced = await db.warranties.count_documents({**base_w, "status": "replaced"})

    all_warranties = await db.warranties.find(base_w, {"_id": 0, "warranty_end": 1, "status": 1, "registration_date": 1}).to_list(100000)
    active = 0
    expired = 0
    for w in all_warranties:
        if w["status"] == "replaced":
            continue
        end_dt = datetime.fromisoformat(w["warranty_end"])
        if end_dt.tzinfo is None:
            end_dt = end_dt.replace(tzinfo=timezone.utc)
        if end_dt < now:
            expired += 1
        else:
            active += 1

    reg_this_month = await db.warranties.count_documents({**base_w, "registration_date": {"$gte": month_start}})
    rep_this_month = await db.replacements.count_documents({**base_r, "replacement_date": {"$gte": month_start}})

    # Last 6 months trend
    trend = []
    for i in range(5, -1, -1):
        ms = (now.replace(day=1) - timedelta(days=i * 30)).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        me = (ms + timedelta(days=32)).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        reg = await db.warranties.count_documents({**base_w, "registration_date": {"$gte": ms.isoformat(), "$lt": me.isoformat()}})
        rep = await db.replacements.count_documents({**base_r, "replacement_date": {"$gte": ms.isoformat(), "$lt": me.isoformat()}})
        trend.append({"month": ms.strftime("%b"), "registrations": reg, "replacements": rep})

    return {
        "total_dealers": total_dealers,
        "total_pumps": total_pumps,
        "active_warranties": active,
        "replaced_pumps": replaced,
        "expired_warranties": expired,
        "registrations_this_month": reg_this_month,
        "replacements_this_month": rep_this_month,
        "trend": trend,
    }

# ---------- Audit Logs ----------
@api.get("/admin/audit-logs")
async def list_audit(limit: int = 200, user=Depends(require_admin)):
    items = await db.audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(limit).to_list(limit)
    return items

# ---------- Exports ----------
def _stream_xlsx(rows: list[dict], headers: list[str], filename: str):
    wb = Workbook()
    ws = wb.active
    ws.title = "Data"
    ws.append(headers)
    for r in rows:
        ws.append([r.get(h, "") for h in headers])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}.xlsx"'},
    )

def _stream_csv(rows: list[dict], headers: list[str], filename: str):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=headers)
    w.writeheader()
    for r in rows:
        w.writerow({h: r.get(h, "") for h in headers})
    buf.seek(0)
    return StreamingResponse(
        iter([buf.read()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'},
    )

@api.get("/admin/export/warranties")
async def export_warranties(fmt: str = "xlsx", user=Depends(require_admin)):
    items = await db.warranties.find({}, {"_id": 0}).sort("registration_date", -1).to_list(10000)
    headers = ["id", "serial_number", "pump_model", "customer_name", "customer_mobile",
               "customer_address", "dealer_name", "registration_date", "warranty_start",
               "warranty_end", "status"]
    if fmt == "csv":
        return _stream_csv(items, headers, "warranties")
    return _stream_xlsx(items, headers, "warranties")

@api.get("/admin/export/replacements")
async def export_replacements(fmt: str = "xlsx", user=Depends(require_admin)):
    items = await db.replacements.find({}, {"_id": 0}).sort("replacement_date", -1).to_list(10000)
    headers = ["id", "original_serial_number", "replacement_serial_number", "replacement_date",
               "remaining_warranty_days", "dealer_name", "reason"]
    if fmt == "csv":
        return _stream_csv(items, headers, "replacements")
    return _stream_xlsx(items, headers, "replacements")

@api.get("/admin/export/dealers")
async def export_dealers(fmt: str = "xlsx", user=Depends(require_admin)):
    items = await db.dealers.find({}, {"_id": 0}).sort("created_at", -1).to_list(10000)
    headers = ["id", "dealer_code", "name", "mobile", "city", "state", "address", "status", "created_at"]
    if fmt == "csv":
        return _stream_csv(items, headers, "dealers")
    return _stream_xlsx(items, headers, "dealers")

# ---------- Warranty Lookup (Both Admin & Dealer) ----------
@api.get("/warranties/lookup")
async def lookup_warranty(serial: str, user=Depends(get_current_user)):
    serial = serial.strip()
    if not serial:
        raise HTTPException(status_code=400, detail="Serial number required")
    query: dict = {"serial_number": serial}
    if user["role"] == "dealer":
        query["dealer_id"] = user["sub"]
    record = await db.warranties.find_one(query, {"_id": 0})
    if not record:
        raise HTTPException(status_code=404, detail="No warranty found for this serial number")

    end_dt = datetime.fromisoformat(record["warranty_end"])
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    now = utc_now()
    remaining = max(0, (end_dt - now).days)
    months_rem = remaining // 30
    days_rem = remaining % 30

    # Compute current status (active/expired) unless replaced/replacement_unit
    current_status = record["status"]
    if current_status not in ("replaced", "replacement_unit"):
        current_status = "active" if end_dt >= now else "expired"

    record["status"] = current_status
    record["remaining_days"] = remaining
    record["remaining_months"] = months_rem
    record["remaining_days_only"] = days_rem

    # If replacement unit, attach replacement record details
    if record.get("original_serial"):
        rep = await db.replacements.find_one({"replacement_serial_number": serial}, {"_id": 0})
        if rep:
            record["replacement_info"] = rep
    # If original was replaced, attach the linked replacement record details
    if record.get("linked_replacement_serial"):
        rep = await db.replacements.find_one({"original_serial_number": serial}, {"_id": 0})
        if rep:
            record["replacement_info"] = rep
    return record


# ---------- Dealer-Wise Report ----------
@api.get("/admin/reports/dealer-wise")
async def dealer_wise_report(
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    dealer_id: Optional[str] = None,
    pump_model: Optional[str] = None,
    user=Depends(require_admin),
):
    q_dealers: dict = {}
    if dealer_id:
        q_dealers["id"] = dealer_id
    dealers = await db.dealers.find(q_dealers, {"_id": 0}).to_list(1000)

    now = utc_now()
    out = []
    for d in dealers:
        wq: dict = {"dealer_id": d["id"]}
        rq: dict = {"dealer_id": d["id"]}
        if pump_model:
            wq["pump_model"] = pump_model
        if date_from or date_to:
            rng: dict = {}
            if date_from: rng["$gte"] = date_from
            if date_to: rng["$lte"] = date_to
            wq["registration_date"] = rng
            rq["replacement_date"] = rng

        warranties = await db.warranties.find(wq, {"_id": 0, "warranty_end": 1, "status": 1}).to_list(100000)
        active = 0
        expired = 0
        for w in warranties:
            if w["status"] == "replaced":
                continue
            end_dt = datetime.fromisoformat(w["warranty_end"])
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=timezone.utc)
            if end_dt >= now:
                active += 1
            else:
                expired += 1

        out.append({
            "dealer_id": d["id"],
            "dealer_code": d["dealer_code"],
            "dealer_name": d["name"],
            "mobile": d["mobile"],
            "warranty_registrations": len(warranties),
            "replacements": await db.replacements.count_documents(rq),
            "active_warranties": active,
            "expired_warranties": expired,
        })
    return out


@api.get("/admin/export/dealer-wise")
async def export_dealer_wise(fmt: str = "xlsx", date_from: Optional[str] = None,
                              date_to: Optional[str] = None, dealer_id: Optional[str] = None,
                              pump_model: Optional[str] = None, user=Depends(require_admin)):
    rows = await dealer_wise_report(date_from, date_to, dealer_id, pump_model, user)
    headers = ["dealer_code", "dealer_name", "mobile", "warranty_registrations",
               "replacements", "active_warranties", "expired_warranties"]
    if fmt == "csv":
        return _stream_csv(rows, headers, "dealer_wise")
    return _stream_xlsx(rows, headers, "dealer_wise")


@api.get("/")
async def root():
    return {"app": "ORIENT WATER MART PUMPS", "status": "ok"}

app.include_router(api)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
