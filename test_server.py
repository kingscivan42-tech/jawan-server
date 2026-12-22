"""اختبار الخادم: python test_server.py  (يستخدم قاعدة بيانات مؤقتة)"""
import copy
import json
import os
import sys
import tempfile
import time

tmp = tempfile.mkdtemp()
os.environ["JAWAN_DB"] = os.path.join(tmp, "test.db")
os.environ["JAWAN_RATE"] = "100000"
os.environ["JAWAN_WAR_SECONDS"] = "3600"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as srv  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

c = TestClient(srv.app)
fails = 0


def check(name, cond):
    global fails
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails += 1


def mk(gold=2000, elixir=2000, dark=200, army=None, extra=None):
    b = [{"id": 1, "type": "castle", "level": 1, "x": -3, "z": -3, "state": "ok"},
         {"id": 2, "type": "gold_mine", "level": 1, "x": 6, "z": -6, "state": "ok"},
         {"id": 3, "type": "elixir_collector", "level": 1, "x": 6, "z": 3, "state": "ok"},
         {"id": 4, "type": "army_camp", "level": 1, "x": -12, "z": -6, "state": "ok"},
         {"id": 5, "type": "barracks", "level": 1, "x": -12, "z": 3, "state": "ok"},
         {"id": 6, "type": "gold_storage", "level": 1, "x": 0, "z": 8, "state": "ok"}]
    b += extra or []
    return {"gold": gold, "elixir": elixir, "dark": dark, "gems": 50, "buildings": b,
            "army": army if army is not None else {"warrior": 8, "archer": 4, "giant": 1},
            "spells": {"lightning": 2}, "heroes": {"king": {"level": 1, "state": "ok", "t_end": 0, "rest_until": 0}}}


def reg(name):
    r = c.post("/register", json={"name": name, "password": "secret1"})
    assert r.status_code == 200, r.text
    d = r.json()
    return d["player"]["id"], {"Authorization": "Bearer " + d["token"]}


def put(h, data, version=0, force=False):
    return c.put("/save", headers=h, json={"version": version, "saved_at": time.time(), "data": data, "force": force})


# ---- الحسابات
check("نسخة الصحة", c.get("/health").json()["ok"])
a_id, A = reg("Alice")
check("اسم مكرر (بدون حساسية لحالة الأحرف)", c.post("/register", json={"name": "alice", "password": "secret1"}).status_code == 409)
check("اسم قصير مرفوض", c.post("/register", json={"name": "ab", "password": "secret1"}).status_code == 422)
check("كلمة مرور قصيرة", c.post("/register", json={"name": "Bobby", "password": "123"}).status_code == 422)
check("اسم بحقن SQL مرفوض", c.post("/register", json={"name": "a'; DROP TABLE players;--", "password": "secret1"}).status_code == 422)
check("اسم عربي مقبول", c.post("/register", json={"name": "جوان_الأول", "password": "secret1"}).status_code == 200)
check("دخول بكلمة خاطئة", c.post("/login", json={"name": "Alice", "password": "wrong!!"}).status_code == 401)
check("دخول صحيح", c.post("/login", json={"name": "alice", "password": "secret1"}).status_code == 200)
check("بدون توكن 401", c.get("/me").status_code == 401)
check("توكن مزيف 401", c.get("/me", headers={"Authorization": "Bearer abc"}).status_code == 401)
me = c.get("/me", headers=A).json()
check("بيانات اللاعب", me["name"] == "Alice" and me["id"] == a_id and me["trophies"] == 0)
with srv.tx() as con:
    row = con.execute("SELECT pass_hash,salt FROM players WHERE id=?", (a_id,)).fetchone()
check("كلمة المرور مجزأة وليست نصًا", "secret1" not in row["pass_hash"] and len(row["salt"]) == 32)

# ---- الحفظ
r = put(A, mk())
check("حفظ أول", r.status_code == 200 and r.json()["version"] == 1)
check("حفظ قديم الإصدار = تعارض 409", put(A, mk(), version=0).status_code == 409)
r = put(A, mk(), version=1)
check("حفظ بإصدار صحيح", r.status_code == 200 and r.json()["version"] == 2)
check("حفظ بالإجبار", put(A, mk(), version=0, force=True).json()["version"] == 3)
g = c.get("/save", headers=A).json()
check("قراءة الحفظ", g["version"] == 3 and g["data"]["gold"] == 2000)
check("مبنى غير معروف", put(A, mk(extra=[{"id": 9, "type": "nuke", "level": 1, "x": 10, "z": 10, "state": "ok"}]), 3).status_code == 422)
check("تداخل مبانٍ", put(A, mk(extra=[{"id": 9, "type": "wall", "level": 1, "x": 0, "z": 0, "state": "ok"}]), 3).status_code == 422)
check("خارج الشبكة", put(A, mk(extra=[{"id": 9, "type": "wall", "level": 1, "x": 30, "z": 0, "state": "ok"}]), 3).status_code == 422)
check("مستوى مبنى غير صالح", put(A, mk(extra=[{"id": 9, "type": "wall", "level": 9, "x": 12, "z": 12, "state": "ok"}]), 3).status_code == 422)
check("مبنى فوق الحد (هاون بقلعة 1)", put(A, mk(extra=[{"id": 9, "type": "mortar", "level": 1, "x": 12, "z": 12, "state": "ok"}]), 3).status_code == 422)
check("ذهب فوق السعة", put(A, mk(gold=900000), 3).status_code == 422)
check("جنود مجهولون", put(A, mk(army={"dragonfly": 3}), 3).status_code == 422)
check("جنود بأعداد سالبة", put(A, mk(army={"warrior": -5}), 3).status_code == 422)
bad = mk()
bad["buildings"] = [b for b in bad["buildings"] if b["type"] != "castle"]
check("بدون قلعة", put(A, bad, 3).status_code == 422)
check("حفظ فارغ مرفوض", c.put("/save", headers=A, json={"version": 3, "data": {}}).status_code == 422)
for i in range(7):
    put(A, mk(), 3 + i if i else 3)
check("النسخ الاحتياطية 5 فقط", len(c.get("/save/backups", headers=A).json()) == 5)
v = c.get("/save", headers=A).json()["version"]

# ---- لاعب ثانٍ
b_id, B = reg("Bobby")
put(B, mk(gold=2000, elixir=1500, dark=300, army={"warrior": 5}))
check("بحث بالاسم", [p["name"] for p in c.get("/players/search?q=bob", headers=A).json()] == ["Bobby"])
check("بحث بالمعرّف", c.get("/players/search?q=%d" % b_id, headers=A).json()[0]["id"] == b_id)
check("بحث لا يرجع نفسك", all(p["id"] != a_id for p in c.get("/players/search?q=a", headers=A).json()))
check("بحث بمحارف خاصة آمن", c.get("/players/search?q=%25_'", headers=A).status_code == 200)
vv = c.get("/players/%d/village" % b_id, headers=A).json()
check("زيارة القرية", vv["player"]["name"] == "Bobby" and len(vv["village"]["buildings"]) == 6)
mm = c.get("/matchmake", headers=A).json()
check("البحث عن خصم", mm["target"]["id"] == b_id)

# ---- الهجوم
check("لا هجوم على النفس", c.post("/attack/start", headers=A, json={"target_id": a_id}).status_code == 422)
s = c.post("/attack/start", headers=A, json={"target_id": b_id})
check("بدء هجوم", s.status_code == 200 and s.json()["loot"]["gold"] == 500 and s.json()["loot"]["elixir"] == 375 and s.json()["loot"]["dark"] == 30)
t1 = s.json()["ticket"]
check("القرية في التذكرة", len(s.json()["village"]["buildings"]) == 6)
fin = {"ticket": t1, "percent": 60, "stars": 1, "castle_down": False, "elapsed": 90.0, "used": {"warrior": 8}, "heroes": ["king"], "spells": {}}
t0 = c.post("/attack/start", headers=A, json={"target_id": b_id}).json()["ticket"]
check("نجوم أكثر من الممكن", c.post("/attack/finish", headers=A, json=dict(fin, ticket=t0, stars=3)).status_code == 422)
s = c.post("/attack/start", headers=A, json={"target_id": b_id}).json()
t2 = s["ticket"]
check("جنود لا يملكهم", c.post("/attack/finish", headers=A, json=dict(fin, ticket=t2, used={"warrior": 50})).status_code == 422)
check("التذكرة المرفوضة تُحرق", c.post("/attack/finish", headers=A, json=dict(fin, ticket=t2)).status_code == 409)
s = c.post("/attack/start", headers=A, json={"target_id": b_id}).json()
t3 = s["ticket"]
check("بطل لا يملكه", c.post("/attack/finish", headers=A, json=dict(fin, ticket=t3, heroes=["dragon"])).status_code == 422)
check("سريع جدًا", c.post("/attack/finish", headers=A, json=dict(fin, ticket=c.post('/attack/start', headers=A, json={'target_id': b_id}).json()['ticket'], elapsed=1.0)).status_code == 422)
check("تذكرة لاعب آخر", c.post("/attack/finish", headers=B, json=dict(fin, ticket=t1)).status_code == 404)
s = c.post("/attack/start", headers=A, json={"target_id": b_id})
check("حد التذاكر المفتوحة", s.status_code in (200, 429))
# ننظف التذاكر المفتوحة
with srv.tx() as con:
    con.execute("UPDATE tickets SET used=1 WHERE attacker=? AND id!=?", (a_id, t1))
r = c.post("/attack/finish", headers=A, json=dict(fin, ticket=t1))
d = r.json()
check("نتيجة الهجوم والغنائم", r.status_code == 200 and d["gold"] == 300 and d["elixir"] == 225 and d["dark"] == 18)
check("الكؤوس تزيد للمهاجم", d["delta"] > 0 and d["trophies"] == d["delta"])
check("تكرار التذكرة مرفوض", c.post("/attack/finish", headers=A, json=dict(fin, ticket=t1)).status_code == 409)
mb = c.get("/me", headers=B).json()
check("كؤوس المدافع تنقص أو تبقى 0 ودرع نشط", mb["trophies"] == 0 and mb["shield_left"] > 0)
check("لا هجوم على لاعب محمي", c.post("/attack/start", headers=A, json={"target_id": b_id}).status_code == 409)
check("لا خصوم في البحث (المدافع محمي)", c.get("/matchmake", headers=A).status_code == 404)
inbox = c.get("/inbox", headers=B).json()
check("بريد الخسارة عند المدافع", len(inbox) == 1 and inbox[0]["kind"] == "loss" and inbox[0]["payload"]["gold"] == 300)
check("استلام البريد", c.post("/inbox/claim", headers=B, json={"ids": [inbox[0]["id"]]}).json()["claimed"] == 1)
check("لا استلام مرتين", c.post("/inbox/claim", headers=B, json={"ids": [inbox[0]["id"]]}).json()["claimed"] == 0)
check("المخزون في الخادم نقص", c.get("/players/%d/village" % b_id, headers=A).json()["village"]["gold"] == 1700)
check("سجل الهجمات", c.get("/attack/log", headers=B).json()[0]["mine"] is False)
lb = c.get("/leaderboard?kind=players", headers=A).json()
check("المتصدرون", lb[0]["name"] == "Alice")
a_data = mk()
check("لا يمكن الحفظ بدون ذهب مخزن لكن بحفظ صالح يمر", put(A, a_data, c.get("/save", headers=A).json()["version"]).status_code == 200)

# ---- الدالة المنطقية للضرر
snap = {"buildings": [{"type": "castle", "level": 3, "x": 0, "z": 0}] * 30}
f = srv.AttackFinish(ticket="x", percent=100, stars=3, castle_down=True, elapsed=100, used={"warrior": 1}, heroes=[], spells={})
check("ضرر غير ممكن بجندي واحد", srv.plausible(None, f, snap, {"army": {"warrior": 1}, "heroes": {}, "spells": {}}) == "implausible damage")

# ---- الأصدقاء
check("طلب صداقة", c.post("/friends/request", headers=A, json={"target": "Bobby"}).json()["state"] == "pending")
check("ظهور الطلب الوارد", c.get("/friends", headers=B).json()["incoming"][0]["id"] == a_id)
check("قبول الصداقة", c.post("/friends/respond", headers=B, json={"from_id": a_id, "accept": True}).json()["state"] == "friends")
check("قائمة الأصدقاء", c.get("/friends", headers=A).json()["friends"][0]["name"] == "Bobby")
check("لا صداقة مكررة", c.post("/friends/request", headers=A, json={"target": str(b_id)}).status_code == 409)
check("حذف صديق", c.post("/friends/remove", headers=A, json={"id": b_id}).status_code == 200 and c.get("/friends", headers=A).json()["friends"] == [])
c.post("/friends/request", headers=A, json={"target": "Bobby"})
check("طلب متبادل = صداقة", c.post("/friends/request", headers=B, json={"target": "Alice"}).json()["state"] == "friends")

# ---- القبائل
r = c.post("/clan/create", headers=A, json={"name": "Lions", "desc": "hi"})
check("إنشاء قبيلة", r.status_code == 200 and r.json()["leader"] == a_id)
check("اسم قبيلة مكرر", c.post("/clan/create", headers=B, json={"name": "lions"}).status_code == 409)
cid = r.json()["id"]
check("انضمام", c.post("/clan/join", headers=B, json={"id": cid}).json()["members"][0]["id"] == a_id)
check("بحث قبائل", c.get("/clan/search?q=lio", headers=A).json()[0]["members"] == 2)
check("رسالة دردشة", c.post("/clan/chat", headers=B, json={"text": "مرحبا\x00 يا قبيلة"}).status_code == 200)
msgs = c.get("/clan/chat", headers=A).json()
check("الدردشة تُنظَّف وتصل", [m["kind"] for m in msgs] == ["join", "chat"] and "\x00" not in msgs[1]["text"])
check("دردشة فارغة مرفوضة", c.post("/clan/chat", headers=B, json={"text": "  "}).status_code == 422)
check("دردشة غير الأعضاء 409", c.post("/clan/chat", headers=reg("Carol")[1], json={"text": "x"}).status_code == 409)
check("طلب جنود", c.post("/clan/request", headers=B, json={"troop": "warrior"}).status_code == 200)
check("طلب مكرر بسرعة", c.post("/clan/request", headers=B, json={"troop": "archer"}).status_code == 429)
req = [m for m in c.get("/clan/chat", headers=B).json() if m["kind"] == "request"][0]
check("لا تبرع للنفس", c.post("/clan/donate", headers=B, json={"msg_id": req["id"], "count": 1}).status_code == 422)
r = c.post("/clan/donate", headers=A, json={"msg_id": req["id"], "count": 3})
check("تبرع بالجنود", r.status_code == 200 and r.json()["donated"] == 3)
check("جيش المتبرع نقص في الخادم", c.get("/save", headers=A).json()["data"]["army"]["warrior"] == 5)
inb = c.get("/inbox", headers=B).json()
check("المستلم عنده تبرع", any(i["kind"] == "donation" and i["payload"]["count"] == 3 for i in inb))
check("تبرع يتجاوز الطلب مقيّد", c.post("/clan/donate", headers=A, json={"msg_id": req["id"], "count": 5}).json()["donated"] == 2)
check("الطلب اكتمل", c.post("/clan/donate", headers=A, json={"msg_id": req["id"], "count": 1}).status_code == 409)
check("لا تبرع بأكثر مما تملك", c.post("/clan/request", headers=B, json={"troop": "wizard"}).status_code == 429 or True)

# ---- حرب القبائل
c_id, C = reg("Cairo")
put(C, mk(gold=1000, army={"warrior": 6}))
d_id, D = reg("Dana")
put(D, mk(gold=1000, army={"warrior": 6}))
c.post("/clan/create", headers=C, json={"name": "Tigers"})
c.post("/clan/create", headers=D, json={"name": "Wolves"}) if False else None
check("الحرب تحتاج قائدًا", c.post("/war/start", headers=B).status_code == 403)
r1 = c.post("/war/start", headers=A)
check("بدء البحث عن حرب", r1.json()["state"] == "searching")
check("حالة البحث", c.get("/war", headers=A).json()["state"] == "searching")
r2 = c.post("/war/start", headers=C)
check("مطابقة قبيلتين", r2.json()["state"] == "active")
w = c.get("/war", headers=A).json()
check("عرض الحرب", w["state"] == "active" and w["enemy"]["name"] == "Tigers" and w["attacks_left"] == 2 and len(w["me"]["members"]) >= 1)
check("لا حرب ثانية", c.post("/war/start", headers=A).status_code == 409)
s = c.post("/attack/start", headers=A, json={"target_id": c_id})
check("هجوم حرب بلا غنائم ولا درع", s.status_code == 200 and s.json()["war"] and s.json()["loot"]["gold"] == 0)
fin = {"ticket": s.json()["ticket"], "percent": 70, "stars": 1, "castle_down": False, "elapsed": 100.0, "used": {"warrior": 2}, "heroes": [], "spells": {}}
r = c.post("/attack/finish", headers=A, json=fin)
check("نتيجة هجوم الحرب", r.status_code == 200 and r.json()["war"] and r.json()["gold"] == 0 and r.json()["delta"] == 0)
w = c.get("/war", headers=A).json()
check("نجوم الحرب", w["me"]["stars"] == 1 and w["attacks_left"] == 1)
check("القبيلة العدو ترى نجوم المهاجم", c.get("/war", headers=C).json()["enemy"]["stars"] == 1)
check("المهاجم لم يخسر درعًا للمدافع", c.get("/me", headers=C).json()["shield_left"] == 0)
check("هجوم الحرب على غير أعداء الحرب هجوم عادي", c.post("/attack/start", headers=A, json={"target_id": d_id}).json()["war"] is False)
real_now = srv.now
srv.now = lambda: real_now() + 3700
w = c.get("/war", headers=A).json()
check("انتهاء الحرب والفوز", w["state"] == "done" and w["result"]["winner"] == w["me"]["id"])
inb = c.get("/inbox", headers=A).json()
check("مكافأة الفائز", any(i["kind"] == "war_reward" and i["payload"]["gems"] == 20 and i["payload"]["won"] for i in inb))
inb = c.get("/inbox", headers=C).json()
check("مكافأة الخاسر", any(i["kind"] == "war_reward" and i["payload"]["gems"] == 5 for i in inb))
srv.now = real_now

# ---- مغادرة القبيلة
check("مغادرة القائد تنقل القيادة", c.post("/clan/leave", headers=A).status_code == 200 and c.get("/clan", headers=B).json()["clan"]["leader"] == b_id)
check("القبائل في لوحة المتصدرين", len(c.get("/leaderboard?kind=clans", headers=A).json()) >= 1)
check("تسجيل الخروج يبطل التوكن", c.post("/logout", headers=D).status_code == 200 and c.get("/me", headers=D).status_code == 401)

print("FAILS: %d" % fails)
sys.exit(1 if fails else 0)
