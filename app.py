"""خادم حروب جوان: حسابات، حفظ سحابي، معارك بين اللاعبين، أصدقاء، قبائل، حروب قبائل.

التشغيل:  uvicorn app:app --host 0.0.0.0 --port 8000
المتغيرات البيئية (اختيارية):
  JAWAN_DB            مسار ملف قاعدة البيانات (الافتراضي server/jawan.db)
  JAWAN_RATE          أقصى عدد طلبات في الدقيقة لكل عنوان IP (الافتراضي 240)
  JAWAN_WAR_SECONDS   مدة حرب القبائل بالثواني (الافتراضي 86400)
  JAWAN_SHIELD_SECONDS مدة الدرع بعد الهجوم (الافتراضي 28800)
"""
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("JAWAN_DB", os.path.join(HERE, "jawan.db"))
RATE = int(os.environ.get("JAWAN_RATE", "240"))
WAR_SECONDS = int(os.environ.get("JAWAN_WAR_SECONDS", str(24 * 3600)))
SHIELD_SECONDS = int(os.environ.get("JAWAN_SHIELD_SECONDS", str(8 * 3600)))
SESSION_SECONDS = 30 * 24 * 3600
TICKET_SECONDS = 15 * 60
BATTLE_SECONDS = 180.0
MAX_CLAN = 30
WAR_ATTACKS = 2
WAR_SIZE = 10

with open(os.path.join(HERE, "game_data.json"), encoding="utf-8") as _f:
    GD = json.load(_f)
BUILD = GD["buildings"]
TROOPS = GD["troops"]
HEROES = GD["heroes"]
SPELLS = GD["spells"]

NAME_RE = re.compile(r"^[\w\u0600-\u06FF]{3,16}$")
CLAN_RE = re.compile(r"^[\w\u0600-\u06FF ]{3,20}$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

app = FastAPI(title="Jawan Wars Server")


def now() -> float:
    return time.time()


# ---------------------------------------------------------------- قاعدة البيانات
SCHEMA = """
CREATE TABLE IF NOT EXISTS players(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE COLLATE NOCASE NOT NULL,
  pass_hash TEXT NOT NULL, salt TEXT NOT NULL, created REAL, last_seen REAL,
  trophies INTEGER DEFAULT 0, shield_until REAL DEFAULT 0, clan_id INTEGER, clan_role TEXT);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, player_id INTEGER, created REAL, expires REAL);
CREATE TABLE IF NOT EXISTS saves(player_id INTEGER PRIMARY KEY, version INTEGER, data TEXT, saved_at REAL, updated REAL);
CREATE TABLE IF NOT EXISTS save_backups(id INTEGER PRIMARY KEY AUTOINCREMENT, player_id INTEGER, version INTEGER, data TEXT, created REAL);
CREATE TABLE IF NOT EXISTS villages(player_id INTEGER PRIMARY KEY, snapshot TEXT, gold INTEGER, elixir INTEGER, dark INTEGER, th INTEGER, updated REAL);
CREATE TABLE IF NOT EXISTS tickets(id TEXT PRIMARY KEY, attacker INTEGER, defender INTEGER, created REAL, used INTEGER DEFAULT 0,
  war_id INTEGER, loot_gold INTEGER, loot_elixir INTEGER, loot_dark INTEGER, army TEXT);
CREATE TABLE IF NOT EXISTS attack_log(id INTEGER PRIMARY KEY AUTOINCREMENT, attacker INTEGER, defender INTEGER, stars INTEGER,
  percent INTEGER, gold INTEGER, elixir INTEGER, dark INTEGER, delta INTEGER, war_id INTEGER, created REAL);
CREATE TABLE IF NOT EXISTS inbox(id INTEGER PRIMARY KEY AUTOINCREMENT, player_id INTEGER, kind TEXT, payload TEXT, created REAL, claimed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS friend_requests(from_id INTEGER, to_id INTEGER, created REAL, PRIMARY KEY(from_id,to_id));
CREATE TABLE IF NOT EXISTS friends(a INTEGER, b INTEGER, created REAL, PRIMARY KEY(a,b));
CREATE TABLE IF NOT EXISTS clans(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE COLLATE NOCASE, descr TEXT, leader INTEGER, created REAL);
CREATE TABLE IF NOT EXISTS clan_msgs(id INTEGER PRIMARY KEY AUTOINCREMENT, clan_id INTEGER, player_id INTEGER, name TEXT,
  kind TEXT, text TEXT, troop TEXT, count INTEGER DEFAULT 0, received INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS war_search(clan_id INTEGER PRIMARY KEY, created REAL);
CREATE TABLE IF NOT EXISTS wars(id INTEGER PRIMARY KEY AUTOINCREMENT, clan_a INTEGER, clan_b INTEGER, start REAL, end REAL, state TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS war_members(war_id INTEGER, clan_id INTEGER, player_id INTEGER, name TEXT, PRIMARY KEY(war_id,player_id));
CREATE TABLE IF NOT EXISTS war_attacks(id INTEGER PRIMARY KEY AUTOINCREMENT, war_id INTEGER, attacker INTEGER, defender INTEGER, stars INTEGER, percent INTEGER, created REAL);
CREATE INDEX IF NOT EXISTS idx_msgs ON clan_msgs(clan_id, id);
CREATE INDEX IF NOT EXISTS idx_inbox ON inbox(player_id, claimed);
"""


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    return con


@contextmanager
def tx():
    con = db()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db() -> None:
    with tx() as con:
        con.executescript(SCHEMA)


init_db()


# ---------------------------------------------------------------- أدوات
def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def hash_pw(pw: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 120_000).hex()


def clean(s: str, n: int) -> str:
    return CTRL_RE.sub("", s).strip()[:n]


def err(code: int, msg: str) -> HTTPException:
    return HTTPException(code, msg)


_hits: dict = {}


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    ip = request.client.host if request.client else "?"
    key = (ip, int(now() // 60))
    _hits[key] = _hits.get(key, 0) + 1
    if len(_hits) > 5000:
        for k in [k for k in _hits if k[1] < int(now() // 60)]:
            _hits.pop(k, None)
    limit = RATE
    if request.url.path in ("/login", "/register"):
        limit = max(10, RATE // 12)
        key2 = (ip, "auth", int(now() // 60))
        _hits[key2] = _hits.get(key2, 0) + 1
        if _hits[key2] > limit:
            return JSONResponse({"detail": "rate limit"}, status_code=429)
    if _hits[key] > RATE:
        return JSONResponse({"detail": "rate limit"}, status_code=429)
    return await call_next(request)


def auth(authorization: Optional[str] = Header(None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise err(401, "auth required")
    with tx() as con:
        row = con.execute("SELECT player_id FROM sessions WHERE token_hash=? AND expires>?",
                          (sha(authorization[7:]), now())).fetchone()
        if not row:
            raise err(401, "bad token")
        con.execute("UPDATE players SET last_seen=? WHERE id=?", (now(), row[0]))
        return int(row[0])


def pub(con, pid: int) -> dict:
    r = con.execute("SELECT p.id,p.name,p.trophies,p.shield_until,p.clan_id,p.clan_role,c.name AS clan_name "
                    "FROM players p LEFT JOIN clans c ON c.id=p.clan_id WHERE p.id=?", (pid,)).fetchone()
    if not r:
        raise err(404, "player not found")
    return {"id": r["id"], "name": r["name"], "trophies": r["trophies"], "clan_id": r["clan_id"],
            "clan_name": r["clan_name"], "clan_role": r["clan_role"],
            "shield_left": max(0.0, r["shield_until"] - now())}


def new_session(con, pid: int) -> str:
    token = secrets.token_urlsafe(32)
    con.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sha(token), pid, now(), now() + SESSION_SECONDS))
    old = con.execute("SELECT token_hash FROM sessions WHERE player_id=? ORDER BY created DESC LIMIT -1 OFFSET 8", (pid,)).fetchall()
    for o in old:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (o[0],))
    return token


# ---------------------------------------------------------------- بيانات اللعبة
def lvl(d: dict, key: str, level: int):
    arr = d[key]
    return arr[min(max(level - 1, 0), len(arr) - 1)]


def capacity(blds: list, res: str) -> int:
    total = 0
    for b in blds:
        d = BUILD[b["type"]]
        if b["type"] == "castle":
            total += lvl(d, "dark_cap" if res == "dark" else "base_cap", b["level"])
        elif d.get("stores") == res and b["state"] != "building":
            total += lvl(d, "cap", b["level"])
    return total


def validate_save(data: Any):
    """يتحقق من بنية الحفظ ويعيد (ok, رسالة, لقطة القرية)."""
    def bad(m):
        return False, m, {}
    if not isinstance(data, dict) or not isinstance(data.get("buildings"), list):
        return bad("bad format")
    raw = data["buildings"]
    if len(raw) > 400:
        return bad("too many buildings")
    occ, counts, norm = set(), {}, []
    castle = 0
    for b in raw:
        if not isinstance(b, dict) or b.get("type") not in BUILD:
            return bad("unknown building")
        try:
            level, x, z = int(b["level"]), int(b["x"]), int(b["z"])
            state = str(b.get("state", "ok"))
        except (KeyError, ValueError, TypeError):
            return bad("bad building")
        d = BUILD[b["type"]]
        if not 1 <= level <= len(d["hp"]):
            return bad("bad level")
        s = d["size"]
        if x < -20 or z < -20 or x + s > 20 or z + s > 20:
            return bad("out of bounds")
        for i in range(s):
            for j in range(s):
                if (x + i, z + j) in occ:
                    return bad("overlap")
                occ.add((x + i, z + j))
        counts[b["type"]] = counts.get(b["type"], 0) + 1
        if b["type"] == "castle":
            castle = level
        norm.append({"type": b["type"], "level": level, "x": x, "z": z, "state": state})
    if counts.get("castle", 0) != 1:
        return bad("need exactly one castle")
    for t, c in counts.items():
        arr = BUILD[t]["max_count"]
        if c > arr[min(castle - 1, len(arr) - 1)]:
            return bad("too many " + t)
    res = {}
    for k in ("gold", "elixir", "dark"):
        try:
            v = int(data.get(k, 0))
        except (ValueError, TypeError):
            return bad("bad resource")
        if v < 0 or v > capacity(norm, k) + 10000:
            return bad("resource over capacity: " + k)
        res[k] = v
    try:
        gems = int(data.get("gems", 0))
    except (ValueError, TypeError):
        return bad("bad gems")
    if not 0 <= gems <= 1_000_000:
        return bad("bad gems")
    for key, table, cap in (("army", TROOPS, 400), ("spells", SPELLS, 100)):
        d = data.get(key, {})
        if not isinstance(d, dict):
            return bad("bad " + key)
        total = 0
        for k, v in d.items():
            if k not in table or not isinstance(v, (int, float)) or v < 0:
                return bad("bad " + key)
            total += int(v)
        if total > cap:
            return bad("too many " + key)
    heroes = data.get("heroes", {})
    if not isinstance(heroes, dict):
        return bad("bad heroes")
    for k, h in heroes.items():
        if k not in HEROES or not isinstance(h, dict) or not 1 <= int(h.get("level", 1)) <= GD["hero_max_level"]:
            return bad("bad heroes")
    snap = {"buildings": [{"type": b["type"], "level": b["level"], "x": b["x"], "z": b["z"]}
                          for b in norm if b["state"] != "building"],
            "th": castle}
    snap.update(res)
    return True, "ok", snap


# ---------------------------------------------------------------- الحسابات
class Creds(BaseModel):
    name: str = Field(max_length=40)
    password: str = Field(max_length=128)


@app.get("/health")
def health():
    return {"ok": True, "time": now()}


@app.post("/register")
def register(c: Creds):
    name = c.name.strip()
    if not NAME_RE.match(name):
        raise err(422, "name must be 3-16 letters/digits")
    if len(c.password) < 6:
        raise err(422, "password too short")
    salt = secrets.token_bytes(16)
    with tx() as con:
        try:
            cur = con.execute("INSERT INTO players(name,pass_hash,salt,created,last_seen) VALUES(?,?,?,?,?)",
                              (name, hash_pw(c.password, salt), salt.hex(), now(), now()))
        except sqlite3.IntegrityError:
            raise err(409, "name taken")
        pid = cur.lastrowid
        return {"token": new_session(con, pid), "player": pub(con, pid)}


@app.post("/login")
def login(c: Creds):
    with tx() as con:
        r = con.execute("SELECT id,pass_hash,salt FROM players WHERE name=?", (c.name.strip(),)).fetchone()
        dummy = hash_pw(c.password, b"x" * 16)
        if not r:
            hmac.compare_digest(dummy, dummy)
            raise err(401, "wrong name or password")
        if not hmac.compare_digest(hash_pw(c.password, bytes.fromhex(r["salt"])), r["pass_hash"]):
            raise err(401, "wrong name or password")
        return {"token": new_session(con, r["id"]), "player": pub(con, r["id"])}


@app.post("/logout")
def logout(authorization: Optional[str] = Header(None), pid: int = Depends(auth)):
    with tx() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (sha(authorization[7:]),))
    return {"ok": True}


@app.get("/me")
def me(pid: int = Depends(auth)):
    with tx() as con:
        p = pub(con, pid)
        p["inbox"] = con.execute("SELECT COUNT(*) FROM inbox WHERE player_id=? AND claimed=0", (pid,)).fetchone()[0]
        v = con.execute("SELECT version,saved_at FROM saves WHERE player_id=?", (pid,)).fetchone()
        p["save_version"] = v["version"] if v else 0
        p["save_saved_at"] = v["saved_at"] if v else 0
        return p


# ---------------------------------------------------------------- الحفظ السحابي
class SaveBody(BaseModel):
    version: int = 0
    saved_at: float = 0
    data: dict
    force: bool = False


@app.put("/save")
def put_save(b: SaveBody, pid: int = Depends(auth)):
    ok, msg, snap = validate_save(b.data)
    if not ok:
        raise err(422, msg)
    with tx() as con:
        row = con.execute("SELECT version,saved_at FROM saves WHERE player_id=?", (pid,)).fetchone()
        if row and not b.force and b.version != row["version"]:
            return JSONResponse({"detail": "conflict", "version": row["version"], "saved_at": row["saved_at"]}, status_code=409)
        newv = (row["version"] + 1) if row else 1
        blob = json.dumps(b.data, ensure_ascii=False)
        con.execute("INSERT INTO saves VALUES(?,?,?,?,?) ON CONFLICT(player_id) DO UPDATE SET version=?,data=?,saved_at=?,updated=?",
                    (pid, newv, blob, b.saved_at, now(), newv, blob, b.saved_at, now()))
        con.execute("INSERT INTO save_backups(player_id,version,data,created) VALUES(?,?,?,?)", (pid, newv, blob, now()))
        con.execute("DELETE FROM save_backups WHERE player_id=? AND id NOT IN (SELECT id FROM save_backups WHERE player_id=? ORDER BY id DESC LIMIT 5)", (pid, pid))
        # الخسائر المعلقة لم تُطبَّق في حفظ العميل بعد
        loss = {"gold": 0, "elixir": 0, "dark": 0}
        for r in con.execute("SELECT payload FROM inbox WHERE player_id=? AND kind='loss' AND claimed=0", (pid,)):
            p = json.loads(r[0])
            for k in loss:
                loss[k] += int(p.get(k, 0))
        g, e, d = (max(0, snap[k] - loss[k]) for k in ("gold", "elixir", "dark"))
        con.execute("INSERT INTO villages VALUES(?,?,?,?,?,?,?) ON CONFLICT(player_id) DO UPDATE SET snapshot=?,gold=?,elixir=?,dark=?,th=?,updated=?",
                    (pid, json.dumps(snap), g, e, d, snap["th"], now(), json.dumps(snap), g, e, d, snap["th"], now()))
        return {"version": newv, "saved_at": b.saved_at}


@app.get("/save")
def get_save(pid: int = Depends(auth)):
    with tx() as con:
        r = con.execute("SELECT version,data,saved_at FROM saves WHERE player_id=?", (pid,)).fetchone()
        if not r:
            raise err(404, "no save")
        return {"version": r["version"], "saved_at": r["saved_at"], "data": json.loads(r["data"])}


@app.get("/save/backups")
def backups(pid: int = Depends(auth)):
    with tx() as con:
        rows = con.execute("SELECT id,version,created FROM save_backups WHERE player_id=? ORDER BY id DESC", (pid,)).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------- اللاعبون
@app.get("/players/search")
def search(q: str = "", pid: int = Depends(auth)):
    q = clean(q, 20)
    if not q:
        return []
    with tx() as con:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        pid_q = int(q) if q.isdigit() else -1
        rows = con.execute("SELECT id FROM players WHERE (name LIKE ? ESCAPE '\\' OR id=?) AND id!=? ORDER BY trophies DESC LIMIT 20",
                           (like, pid_q, pid)).fetchall()
        return [pub(con, r[0]) for r in rows]


@app.get("/players/{target}/village")
def player_village(target: int, pid: int = Depends(auth)):
    with tx() as con:
        v = con.execute("SELECT snapshot,gold,elixir,dark FROM villages WHERE player_id=?", (target,)).fetchone()
        if not v:
            raise err(404, "no village")
        snap = json.loads(v["snapshot"])
        snap.update({"gold": v["gold"], "elixir": v["elixir"], "dark": v["dark"]})
        return {"player": pub(con, target), "village": snap}


@app.get("/matchmake")
def matchmake(pid: int = Depends(auth)):
    with tx() as con:
        me_tr = con.execute("SELECT trophies FROM players WHERE id=?", (pid,)).fetchone()[0]
        for rng in (200, 500, 100000):
            r = con.execute(
                "SELECT p.id FROM players p JOIN villages v ON v.player_id=p.id WHERE p.id!=? AND p.shield_until<? "
                "AND ABS(p.trophies-?)<=? AND p.id NOT IN (SELECT defender FROM attack_log WHERE attacker=? AND created>?) "
                "ORDER BY RANDOM() LIMIT 1", (pid, now(), me_tr, rng, pid, now() - 1800)).fetchone()
            if r:
                return {"target": pub(con, r[0])}
        raise err(404, "no opponents")


@app.get("/leaderboard")
def leaderboard(kind: str = "players", pid: int = Depends(auth)):
    with tx() as con:
        if kind == "clans":
            rows = con.execute("SELECT c.id,c.name,COALESCE(SUM(p.trophies),0) AS tr,COUNT(p.id) AS members FROM clans c "
                               "LEFT JOIN players p ON p.clan_id=c.id GROUP BY c.id ORDER BY tr DESC LIMIT 50").fetchall()
            return [{"id": r["id"], "name": r["name"], "trophies": r["tr"], "members": r["members"]} for r in rows]
        rows = con.execute("SELECT id FROM players ORDER BY trophies DESC, id LIMIT 50").fetchall()
        return [pub(con, r[0]) for r in rows]


# ---------------------------------------------------------------- الهجوم
def th_cap(th: int, kind: str) -> int:
    caps = {"gold": [1000, 3000, 7000], "elixir": [1000, 3000, 7000], "dark": [100, 300, 600]}[kind]
    return caps[min(max(th, 1), 3) - 1]


def _active_war(con, clan_id: Optional[int]):
    if not clan_id:
        return None
    settle_wars(con)
    return con.execute("SELECT * FROM wars WHERE state='active' AND (clan_a=? OR clan_b=?) ORDER BY id DESC LIMIT 1",
                       (clan_id, clan_id)).fetchone()


class AttackStart(BaseModel):
    target_id: int


@app.post("/attack/start")
def attack_start(b: AttackStart, pid: int = Depends(auth)):
    if b.target_id == pid:
        raise err(422, "cannot attack yourself")
    with tx() as con:
        me_row = con.execute("SELECT clan_id,trophies FROM players WHERE id=?", (pid,)).fetchone()
        sv = con.execute("SELECT data FROM saves WHERE player_id=?", (pid,)).fetchone()
        if not sv:
            raise err(409, "sync your village first")
        v = con.execute("SELECT snapshot,gold,elixir,dark,th FROM villages WHERE player_id=?", (b.target_id,)).fetchone()
        if not v:
            raise err(404, "target has no village")
        war_id = None
        war = _active_war(con, me_row["clan_id"])
        if war:
            enemy = war["clan_b"] if war["clan_a"] == me_row["clan_id"] else war["clan_a"]
            if con.execute("SELECT 1 FROM war_members WHERE war_id=? AND clan_id=? AND player_id=?", (war["id"], enemy, b.target_id)).fetchone():
                used = con.execute("SELECT COUNT(*) FROM war_attacks WHERE war_id=? AND attacker=?", (war["id"], pid)).fetchone()[0]
                if used >= WAR_ATTACKS:
                    raise err(409, "no war attacks left")
                war_id = war["id"]
        if war_id is None:
            t = con.execute("SELECT shield_until FROM players WHERE id=?", (b.target_id,)).fetchone()
            if t["shield_until"] > now():
                raise err(409, "target is shielded")
        open_t = con.execute("SELECT COUNT(*) FROM tickets WHERE attacker=? AND used=0 AND created>?", (pid, now() - TICKET_SECONDS)).fetchone()[0]
        if open_t >= 3:
            raise err(429, "too many open attacks")
        loot = {"gold": 0, "elixir": 0, "dark": 0}
        if war_id is None:
            loot = {"gold": min(int(v["gold"] * 0.25), th_cap(v["th"], "gold")),
                    "elixir": min(int(v["elixir"] * 0.25), th_cap(v["th"], "elixir")),
                    "dark": min(int(v["dark"] * 0.10), th_cap(v["th"], "dark"))}
        save = json.loads(sv["data"])
        army = {"army": save.get("army", {}), "spells": save.get("spells", {}),
                "heroes": {k: int(h.get("level", 1)) for k, h in save.get("heroes", {}).items()}}
        tid = secrets.token_urlsafe(12)
        con.execute("INSERT INTO tickets VALUES(?,?,?,?,0,?,?,?,?,?)",
                    (tid, pid, b.target_id, now(), war_id, loot["gold"], loot["elixir"], loot["dark"], json.dumps(army)))
        snap = json.loads(v["snapshot"])
        snap.update({"gold": loot["gold"], "elixir": loot["elixir"], "dark": loot["dark"]})
        return {"ticket": tid, "village": snap, "target": pub(con, b.target_id), "loot": loot,
                "war": war_id is not None, "expires": now() + TICKET_SECONDS}


class AttackFinish(BaseModel):
    ticket: str
    percent: int = Field(ge=0, le=100)
    stars: int = Field(ge=0, le=3)
    castle_down: bool = False
    elapsed: float = Field(ge=0, le=1000)
    used: dict = {}
    heroes: list = []
    spells: dict = {}


def _dps(st: dict) -> float:
    return float(st["dmg"]) / max(float(st["cd"]), 0.1)


def plausible(t, f: AttackFinish, snap: dict, army: dict) -> Optional[str]:
    # عدد الجنود المستخدمة لا يتجاوز ما في الحفظ
    for k, n in f.used.items():
        if k not in TROOPS or not isinstance(n, int) or n < 0:
            return "bad troops"
        if n > int(army["army"].get(k, 0)):
            return "more troops than owned"
    for h in f.heroes:
        if h not in army["heroes"]:
            return "hero not owned"
    for k, n in f.spells.items():
        if k not in SPELLS or not isinstance(n, int) or n < 0 or n > int(army["spells"].get(k, 0)):
            return "bad spells"
    if f.percent > 0 and not f.used and not f.heroes:
        return "no troops used"
    if f.percent > 0 and f.elapsed < 5:
        return "too fast"
    max_stars = (1 if f.percent >= 50 else 0) + (1 if f.castle_down else 0) + (1 if f.percent >= 100 else 0)
    if f.stars > max_stars:
        return "stars mismatch"
    # الضرر الأقصى الممكن بالجنود المستخدمة
    cap = 0.0
    for k, n in f.used.items():
        cap += n * _dps(TROOPS[k]) * BATTLE_SECONDS
    for h in f.heroes:
        lv = army["heroes"][h]
        cap += _dps(HEROES[h]) * (1 + 0.4 * (lv - 1)) * BATTLE_SECONDS + 200 * (1 + 0.4 * (lv - 1))
    cap += int(f.spells.get("lightning", 0)) * float(SPELLS["lightning"]["dmg"]) * 4
    cap *= 3.0
    total = 0.0
    for b in snap["buildings"]:
        if b["type"] not in ("wall", "bomb_trap"):
            total += float(lvl(BUILD[b["type"]], "hp", b["level"]))
    if total * f.percent / 100.0 > cap:
        return "implausible damage"
    return None


def trophy_delta(att: int, dfn: int, stars: int):
    expected = 1.0 / (1.0 + 10 ** ((dfn - att) / 400.0))
    if stars >= 1:
        d = max(5, min(45, round(32 * (1 - expected)) + 5 * (stars - 1)))
        return d, -max(0, round(0.8 * d))
    d = -max(3, min(30, round(32 * expected)))
    return d, max(0, round(0.5 * abs(d)))


@app.post("/attack/finish")
def attack_finish(f: AttackFinish, pid: int = Depends(auth)):
    with tx() as con:
        t = con.execute("SELECT * FROM tickets WHERE id=?", (f.ticket,)).fetchone()
        if not t or t["attacker"] != pid:
            raise err(404, "ticket not found")
        if t["used"]:
            raise err(409, "ticket already used")
        if now() - t["created"] > TICKET_SECONDS:
            raise err(410, "ticket expired")
        v = con.execute("SELECT snapshot FROM villages WHERE player_id=?", (t["defender"],)).fetchone()
        snap = json.loads(v["snapshot"])
        problem = plausible(t, f, snap, json.loads(t["army"]))
        if problem:
            con.execute("UPDATE tickets SET used=1 WHERE id=?", (f.ticket,))
            con.commit()  # نحرق التذكرة المرفوضة حتى لا يُعاد استخدامها
            raise err(422, "rejected: " + problem)
        cur = con.execute("UPDATE tickets SET used=1 WHERE id=? AND used=0", (f.ticket,))
        if cur.rowcount != 1:
            raise err(409, "ticket already used")
        res = {"gold": 0, "elixir": 0, "dark": 0, "delta": 0, "war": t["war_id"] is not None}
        delta = 0
        if t["war_id"] is not None:
            con.execute("INSERT INTO war_attacks(war_id,attacker,defender,stars,percent,created) VALUES(?,?,?,?,?,?)",
                        (t["war_id"], pid, t["defender"], f.stars, f.percent, now()))
        else:
            for k in ("gold", "elixir", "dark"):
                res[k] = int(round(t["loot_" + k] * f.percent / 100.0))
            a = con.execute("SELECT trophies FROM players WHERE id=?", (pid,)).fetchone()[0]
            d = con.execute("SELECT trophies FROM players WHERE id=?", (t["defender"],)).fetchone()[0]
            da, dd = trophy_delta(a, d, f.stars)
            delta = da
            con.execute("UPDATE players SET trophies=MAX(0,trophies+?), shield_until=0 WHERE id=?", (da, pid))
            con.execute("UPDATE players SET trophies=MAX(0,trophies+?) WHERE id=?", (dd, t["defender"]))
            if f.percent >= 50:
                con.execute("UPDATE players SET shield_until=? WHERE id=?", (now() + SHIELD_SECONDS, t["defender"]))
            if any(res[k] for k in ("gold", "elixir", "dark")):
                con.execute("INSERT INTO inbox(player_id,kind,payload,created) VALUES(?,?,?,?)",
                            (t["defender"], "loss", json.dumps({"gold": res["gold"], "elixir": res["elixir"], "dark": res["dark"],
                                                                "by": pub(con, pid)["name"], "stars": f.stars}), now()))
                con.execute("UPDATE villages SET gold=MAX(0,gold-?),elixir=MAX(0,elixir-?),dark=MAX(0,dark-?) WHERE player_id=?",
                            (res["gold"], res["elixir"], res["dark"], t["defender"]))
        con.execute("INSERT INTO attack_log(attacker,defender,stars,percent,gold,elixir,dark,delta,war_id,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (pid, t["defender"], f.stars, f.percent, res["gold"], res["elixir"], res["dark"], delta, t["war_id"], now()))
        res["delta"] = delta
        res["trophies"] = con.execute("SELECT trophies FROM players WHERE id=?", (pid,)).fetchone()[0]
        return res


@app.get("/attack/log")
def attack_log(pid: int = Depends(auth)):
    with tx() as con:
        rows = con.execute("SELECT * FROM attack_log WHERE attacker=? OR defender=? ORDER BY id DESC LIMIT 30", (pid, pid)).fetchall()
        out = []
        for r in rows:
            out.append({"attacker": pub(con, r["attacker"])["name"], "defender": pub(con, r["defender"])["name"],
                        "stars": r["stars"], "percent": r["percent"], "gold": r["gold"], "elixir": r["elixir"],
                        "dark": r["dark"], "delta": r["delta"], "mine": r["attacker"] == pid, "created": r["created"]})
        return out


# ---------------------------------------------------------------- صندوق الوارد
@app.get("/inbox")
def inbox(pid: int = Depends(auth)):
    with tx() as con:
        rows = con.execute("SELECT id,kind,payload,created FROM inbox WHERE player_id=? AND claimed=0 ORDER BY id LIMIT 50", (pid,)).fetchall()
        return [{"id": r["id"], "kind": r["kind"], "payload": json.loads(r["payload"]), "created": r["created"]} for r in rows]


class Claim(BaseModel):
    ids: list[int]


@app.post("/inbox/claim")
def inbox_claim(c: Claim, pid: int = Depends(auth)):
    n = 0
    with tx() as con:
        for i in c.ids[:100]:
            n += con.execute("UPDATE inbox SET claimed=1 WHERE id=? AND player_id=? AND claimed=0", (i, pid)).rowcount
    return {"claimed": n}


# ---------------------------------------------------------------- الأصدقاء
class Target(BaseModel):
    target: str = Field(max_length=40)


def _find(con, ref: str) -> int:
    ref = ref.strip()
    r = con.execute("SELECT id FROM players WHERE id=? OR name=?", (int(ref) if ref.isdigit() else -1, ref)).fetchone()
    if not r:
        raise err(404, "player not found")
    return int(r[0])


def _are_friends(con, a: int, b: int) -> bool:
    x, y = min(a, b), max(a, b)
    return con.execute("SELECT 1 FROM friends WHERE a=? AND b=?", (x, y)).fetchone() is not None


@app.post("/friends/request")
def friend_request(t: Target, pid: int = Depends(auth)):
    with tx() as con:
        other = _find(con, t.target)
        if other == pid:
            raise err(422, "cannot add yourself")
        if _are_friends(con, pid, other):
            raise err(409, "already friends")
        if con.execute("SELECT 1 FROM friend_requests WHERE from_id=? AND to_id=?", (other, pid)).fetchone():
            # طلب متبادل = صداقة مباشرة
            con.execute("DELETE FROM friend_requests WHERE from_id=? AND to_id=?", (other, pid))
            con.execute("INSERT INTO friends VALUES(?,?,?)", (min(pid, other), max(pid, other), now()))
            return {"state": "friends"}
        n = con.execute("SELECT COUNT(*) FROM friend_requests WHERE from_id=?", (pid,)).fetchone()[0]
        if n >= 50:
            raise err(429, "too many pending requests")
        con.execute("INSERT OR IGNORE INTO friend_requests VALUES(?,?,?)", (pid, other, now()))
        return {"state": "pending"}


class Respond(BaseModel):
    from_id: int
    accept: bool


@app.post("/friends/respond")
def friend_respond(r: Respond, pid: int = Depends(auth)):
    with tx() as con:
        cur = con.execute("DELETE FROM friend_requests WHERE from_id=? AND to_id=?", (r.from_id, pid))
        if cur.rowcount != 1:
            raise err(404, "no such request")
        if r.accept:
            con.execute("INSERT OR IGNORE INTO friends VALUES(?,?,?)", (min(pid, r.from_id), max(pid, r.from_id), now()))
        return {"state": "friends" if r.accept else "declined"}


class IdBody(BaseModel):
    id: int


@app.post("/friends/remove")
def friend_remove(b: IdBody, pid: int = Depends(auth)):
    with tx() as con:
        con.execute("DELETE FROM friends WHERE a=? AND b=?", (min(pid, b.id), max(pid, b.id)))
    return {"ok": True}


@app.get("/friends")
def friends(pid: int = Depends(auth)):
    with tx() as con:
        fr = [pub(con, r[0] if r[0] != pid else r[1]) for r in con.execute("SELECT a,b FROM friends WHERE a=? OR b=?", (pid, pid))]
        inc = [pub(con, r[0]) for r in con.execute("SELECT from_id FROM friend_requests WHERE to_id=?", (pid,))]
        out = [pub(con, r[0]) for r in con.execute("SELECT to_id FROM friend_requests WHERE from_id=?", (pid,))]
        return {"friends": fr, "incoming": inc, "outgoing": out}


# ---------------------------------------------------------------- القبائل
def _clan_info(con, cid: int) -> dict:
    c = con.execute("SELECT * FROM clans WHERE id=?", (cid,)).fetchone()
    mem = con.execute("SELECT id FROM players WHERE clan_id=? ORDER BY CASE clan_role WHEN 'leader' THEN 0 ELSE 1 END, trophies DESC", (cid,)).fetchall()
    members = [pub(con, m[0]) for m in mem]
    return {"id": c["id"], "name": c["name"], "desc": c["descr"], "leader": c["leader"], "members": members,
            "trophies": sum(m["trophies"] for m in members)}


class ClanCreate(BaseModel):
    name: str = Field(max_length=40)
    desc: str = Field("", max_length=200)


@app.post("/clan/create")
def clan_create(b: ClanCreate, pid: int = Depends(auth)):
    name = clean(b.name, 20)
    if not CLAN_RE.match(name):
        raise err(422, "bad clan name")
    with tx() as con:
        if con.execute("SELECT clan_id FROM players WHERE id=?", (pid,)).fetchone()[0]:
            raise err(409, "already in a clan")
        try:
            cur = con.execute("INSERT INTO clans(name,descr,leader,created) VALUES(?,?,?,?)", (name, clean(b.desc, 80), pid, now()))
        except sqlite3.IntegrityError:
            raise err(409, "clan name taken")
        con.execute("UPDATE players SET clan_id=?, clan_role='leader' WHERE id=?", (cur.lastrowid, pid))
        return _clan_info(con, cur.lastrowid)


@app.get("/clan/search")
def clan_search(q: str = "", pid: int = Depends(auth)):
    q = clean(q, 20)
    with tx() as con:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = con.execute("SELECT id FROM clans WHERE name LIKE ? ESCAPE '\\' LIMIT 20", (like,)).fetchall()
        out = []
        for r in rows:
            info = _clan_info(con, r[0])
            out.append({"id": info["id"], "name": info["name"], "desc": info["desc"], "members": len(info["members"]), "trophies": info["trophies"]})
        return out


@app.post("/clan/join")
def clan_join(b: IdBody, pid: int = Depends(auth)):
    with tx() as con:
        if con.execute("SELECT clan_id FROM players WHERE id=?", (pid,)).fetchone()[0]:
            raise err(409, "already in a clan")
        if not con.execute("SELECT 1 FROM clans WHERE id=?", (b.id,)).fetchone():
            raise err(404, "clan not found")
        if con.execute("SELECT COUNT(*) FROM players WHERE clan_id=?", (b.id,)).fetchone()[0] >= MAX_CLAN:
            raise err(409, "clan is full")
        con.execute("UPDATE players SET clan_id=?, clan_role='member' WHERE id=?", (b.id, pid))
        _sys_msg(con, b.id, pid, "join", "")
        return _clan_info(con, b.id)


def _sys_msg(con, cid: int, pid: int, kind: str, text: str, troop: str = "", count: int = 0) -> int:
    name = con.execute("SELECT name FROM players WHERE id=?", (pid,)).fetchone()[0]
    cur = con.execute("INSERT INTO clan_msgs(clan_id,player_id,name,kind,text,troop,count,created) VALUES(?,?,?,?,?,?,?,?)",
                      (cid, pid, name, kind, text, troop, count, now()))
    return cur.lastrowid


@app.post("/clan/leave")
def clan_leave(pid: int = Depends(auth)):
    with tx() as con:
        r = con.execute("SELECT clan_id,clan_role FROM players WHERE id=?", (pid,)).fetchone()
        cid = r["clan_id"]
        if not cid:
            raise err(409, "not in a clan")
        con.execute("UPDATE players SET clan_id=NULL, clan_role=NULL WHERE id=?", (pid,))
        rest = con.execute("SELECT id FROM players WHERE clan_id=? ORDER BY trophies DESC", (cid,)).fetchall()
        if not rest:
            for tbl in ("clans", "war_search"):
                con.execute("DELETE FROM %s WHERE %s=?" % (tbl, "id" if tbl == "clans" else "clan_id"), (cid,))
            con.execute("DELETE FROM clan_msgs WHERE clan_id=?", (cid,))
        elif r["clan_role"] == "leader":
            con.execute("UPDATE players SET clan_role='leader' WHERE id=?", (rest[0][0],))
            con.execute("UPDATE clans SET leader=? WHERE id=?", (rest[0][0], cid))
        return {"ok": True}


@app.get("/clan")
def my_clan(pid: int = Depends(auth)):
    with tx() as con:
        cid = con.execute("SELECT clan_id FROM players WHERE id=?", (pid,)).fetchone()[0]
        return {"clan": _clan_info(con, cid) if cid else None}


def _my_clan(con, pid: int) -> int:
    cid = con.execute("SELECT clan_id FROM players WHERE id=?", (pid,)).fetchone()[0]
    if not cid:
        raise err(409, "not in a clan")
    return int(cid)


@app.get("/clan/chat")
def chat_get(after: int = 0, pid: int = Depends(auth)):
    with tx() as con:
        cid = _my_clan(con, pid)
        rows = con.execute("SELECT * FROM clan_msgs WHERE clan_id=? AND id>? ORDER BY id DESC LIMIT 50", (cid, after)).fetchall()
        return [{"id": r["id"], "player_id": r["player_id"], "name": r["name"], "kind": r["kind"], "text": r["text"],
                 "troop": r["troop"], "count": r["count"], "received": r["received"], "created": r["created"]}
                for r in reversed(rows)]


class ChatBody(BaseModel):
    text: str = Field(max_length=300)


@app.post("/clan/chat")
def chat_post(b: ChatBody, pid: int = Depends(auth)):
    text = clean(b.text, 200)
    if not text:
        raise err(422, "empty message")
    with tx() as con:
        cid = _my_clan(con, pid)
        recent = con.execute("SELECT COUNT(*) FROM clan_msgs WHERE player_id=? AND created>?", (pid, now() - 10)).fetchone()[0]
        if recent >= 5:
            raise err(429, "slow down")
        return {"id": _sys_msg(con, cid, pid, "chat", text)}


class ReqBody(BaseModel):
    troop: str


@app.post("/clan/request")
def clan_request(b: ReqBody, pid: int = Depends(auth)):
    if b.troop not in TROOPS:
        raise err(422, "unknown troop")
    with tx() as con:
        cid = _my_clan(con, pid)
        last = con.execute("SELECT created FROM clan_msgs WHERE player_id=? AND kind='request' ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
        if last and now() - last[0] < 60:
            raise err(429, "wait before requesting again")
        return {"id": _sys_msg(con, cid, pid, "request", "", b.troop, 5)}


class DonateBody(BaseModel):
    msg_id: int
    count: int = Field(ge=1, le=5)


@app.post("/clan/donate")
def clan_donate(b: DonateBody, pid: int = Depends(auth)):
    with tx() as con:
        cid = _my_clan(con, pid)
        m = con.execute("SELECT * FROM clan_msgs WHERE id=? AND clan_id=? AND kind='request'", (b.msg_id, cid)).fetchone()
        if not m:
            raise err(404, "request not found")
        if m["player_id"] == pid:
            raise err(422, "cannot donate to yourself")
        if now() - m["created"] > 3600:
            raise err(410, "request expired")
        n = min(b.count, m["count"] - m["received"])
        if n <= 0:
            raise err(409, "request already filled")
        sv = con.execute("SELECT data FROM saves WHERE player_id=?", (pid,)).fetchone()
        if not sv:
            raise err(409, "sync your village first")
        save = json.loads(sv["data"])
        have = int(save.get("army", {}).get(m["troop"], 0))
        if have < n:
            raise err(409, "you do not have enough troops")
        save["army"][m["troop"]] = have - n
        con.execute("UPDATE saves SET data=? WHERE player_id=?", (json.dumps(save, ensure_ascii=False), pid))
        con.execute("UPDATE clan_msgs SET received=received+? WHERE id=?", (n, m["id"]))
        donor = con.execute("SELECT name FROM players WHERE id=?", (pid,)).fetchone()[0]
        con.execute("INSERT INTO inbox(player_id,kind,payload,created) VALUES(?,?,?,?)",
                    (m["player_id"], "donation", json.dumps({"troop": m["troop"], "count": n, "from": donor}), now()))
        _sys_msg(con, cid, pid, "donate", m["name"], m["troop"], n)
        return {"donated": n, "troop": m["troop"]}


# ---------------------------------------------------------------- حروب القبائل
def settle_wars(con) -> None:
    for w in con.execute("SELECT * FROM wars WHERE state='active' AND end<=?", (now(),)).fetchall():
        stars = {w["clan_a"]: 0, w["clan_b"]: 0}
        pct = {w["clan_a"]: 0, w["clan_b"]: 0}
        for m in con.execute("SELECT player_id,clan_id FROM war_members WHERE war_id=?", (w["id"],)).fetchall():
            best = con.execute("SELECT MAX(stars) AS s, MAX(percent) AS p FROM war_attacks WHERE war_id=? AND defender=?", (w["id"], m["player_id"])).fetchone()
            enemy = w["clan_b"] if m["clan_id"] == w["clan_a"] else w["clan_a"]
            stars[enemy] += best["s"] or 0
            pct[enemy] += best["p"] or 0
        if (stars[w["clan_a"]], pct[w["clan_a"]]) > (stars[w["clan_b"]], pct[w["clan_b"]]):
            winner = w["clan_a"]
        elif (stars[w["clan_a"]], pct[w["clan_a"]]) < (stars[w["clan_b"]], pct[w["clan_b"]]):
            winner = w["clan_b"]
        else:
            winner = 0
        for m in con.execute("SELECT player_id,clan_id FROM war_members WHERE war_id=?", (w["id"],)).fetchall():
            gems = 10 if winner == 0 else (20 if m["clan_id"] == winner else 5)
            con.execute("INSERT INTO inbox(player_id,kind,payload,created) VALUES(?,?,?,?)",
                        (m["player_id"], "war_reward", json.dumps({"gems": gems, "won": winner == m["clan_id"], "draw": winner == 0}), now()))
        con.execute("UPDATE wars SET state='done', result=? WHERE id=?",
                    (json.dumps({"winner": winner, "stars": {str(k): v for k, v in stars.items()}}), w["id"]))


def _war_view(con, w, pid: int, my_clan: int) -> dict:
    enemy = w["clan_b"] if w["clan_a"] == my_clan else w["clan_a"]
    names = {c: con.execute("SELECT name FROM clans WHERE id=?", (c,)).fetchone()[0] for c in (my_clan, enemy)}
    stars = {my_clan: 0, enemy: 0}
    members = {my_clan: [], enemy: []}
    for m in con.execute("SELECT * FROM war_members WHERE war_id=?", (w["id"],)).fetchall():
        best = con.execute("SELECT COALESCE(MAX(stars),0) AS s, COALESCE(MAX(percent),0) AS p FROM war_attacks WHERE war_id=? AND defender=?", (w["id"], m["player_id"])).fetchone()
        att = con.execute("SELECT COUNT(*) FROM war_attacks WHERE war_id=? AND attacker=?", (w["id"], m["player_id"])).fetchone()[0]
        other = w["clan_b"] if m["clan_id"] == w["clan_a"] else w["clan_a"]
        stars[other] += best["s"]
        members[m["clan_id"]].append({"id": m["player_id"], "name": m["name"], "best_stars": best["s"], "best_percent": best["p"], "attacks_used": att})
    mine_used = con.execute("SELECT COUNT(*) FROM war_attacks WHERE war_id=? AND attacker=?", (w["id"], pid)).fetchone()[0]
    return {"state": w["state"], "id": w["id"], "ends_in": max(0.0, w["end"] - now()),
            "me": {"id": my_clan, "name": names[my_clan], "stars": stars[my_clan], "members": members[my_clan]},
            "enemy": {"id": enemy, "name": names[enemy], "stars": stars[enemy], "members": members[enemy]},
            "attacks_left": max(0, WAR_ATTACKS - mine_used), "result": json.loads(w["result"]) if w["result"] else None}


@app.post("/war/start")
def war_start(pid: int = Depends(auth)):
    with tx() as con:
        cid = _my_clan(con, pid)
        if con.execute("SELECT clan_role FROM players WHERE id=?", (pid,)).fetchone()[0] != "leader":
            raise err(403, "only the leader can start a war")
        settle_wars(con)
        if con.execute("SELECT 1 FROM wars WHERE state='active' AND (clan_a=? OR clan_b=?)", (cid, cid)).fetchone():
            raise err(409, "already in a war")

        def roster(c: int):
            rows = con.execute("SELECT p.id,p.name FROM players p JOIN villages v ON v.player_id=p.id WHERE p.clan_id=? ORDER BY p.trophies DESC LIMIT ?", (c, WAR_SIZE)).fetchall()
            return rows
        mine = roster(cid)
        if not mine:
            raise err(409, "no members with a synced village")
        other = con.execute("SELECT clan_id FROM war_search WHERE clan_id!=? ORDER BY created LIMIT 1", (cid,)).fetchone()
        if not other:
            con.execute("INSERT OR REPLACE INTO war_search VALUES(?,?)", (cid, now()))
            return {"state": "searching"}
        oc = other[0]
        theirs = roster(oc)
        if not theirs:
            con.execute("DELETE FROM war_search WHERE clan_id=?", (oc,))
            con.execute("INSERT OR REPLACE INTO war_search VALUES(?,?)", (cid, now()))
            return {"state": "searching"}
        con.execute("DELETE FROM war_search WHERE clan_id IN (?,?)", (cid, oc))
        cur = con.execute("INSERT INTO wars(clan_a,clan_b,start,end,state) VALUES(?,?,?,?,'active')", (cid, oc, now(), now() + WAR_SECONDS))
        for c, rows in ((cid, mine), (oc, theirs)):
            for r in rows:
                con.execute("INSERT INTO war_members VALUES(?,?,?,?)", (cur.lastrowid, c, r["id"], r["name"]))
        return {"state": "active", "id": cur.lastrowid}


@app.get("/war")
def war_status(pid: int = Depends(auth)):
    with tx() as con:
        cid = _my_clan(con, pid)
        settle_wars(con)
        w = con.execute("SELECT * FROM wars WHERE clan_a=? OR clan_b=? ORDER BY id DESC LIMIT 1", (cid, cid)).fetchone()
        if w and (w["state"] == "active" or now() - w["end"] < 24 * 3600):
            return _war_view(con, w, pid, cid)
        if con.execute("SELECT 1 FROM war_search WHERE clan_id=?", (cid,)).fetchone():
            return {"state": "searching"}
        return {"state": "none"}
